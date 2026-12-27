# E15: an isolated host on a real machine (docs/specs/SPEC-037-response-channel.md, *Acceptance
# criteria*, E15, its six points, with that SPEC's Amendments 2026-12-25; SPEC-024's second and third
# Amendments 2026-12-25), on PE, with the agent installed, enrolled and given the server's command
# key. PE takes it: the local release and a reinstallation undo what it does. It runs after E16's
# upgrade (e16-goodbyes.ps1), on the parameter file's version: uninstall and msiexec run that
# version's setup, so prepare and those two refuse when another one is installed.
#
# The steps, in this order, one run each; WSL's own, from prepare: wsl, wsl-back, vpn, uninstall,
# msiexec, by-hand, restore.
#   prepare    the listener, two inbound rules for H1's address alone, WSL, PE's probe, and the
#              baseline of every probe.
#   isolated   an isolation ordered on the server; what each probe gets, the agent's heartbeats, and
#              a process of this script ended by an order (point 1). PE stays isolated.
#   reboot     a restart while isolated, read by a startup task with nobody signed in, with the
#              service running and then stopped (point 2). PE stays isolated.
#   released   released from the server; isolated again, and released on the host with the service
#              stopped (point 3). It also reads what H1 got from PE during the restart.
#   vpn        isolated while the server is reached through OpenVPN: undone after 5 minutes (4).
#   wsl        a WSL 2 distribution with mirrored networking that runs, one connection to H1 open,
#              when the order comes: its end, a start refused, and a restart (6, as that SPEC's
#              Amendment 2026-12-26 has it). PE stays isolated, and the distribution stays for the
#              steps after it, which read WSL too.
#   wsl-back   a start refused after the restart; WSL given back by an order, and by the release on
#              the host with the service stopped (6).
#   uninstall  the setup's own uninstallation while isolated, and the setup again (5).
#   msiexec    the MSI removed with msiexec while isolated, a restart, and the setup again (5): with
#              WSL's distribution there, -Step by-hand puts it back.
#   by-hand    WSL still off after that restart, the runbook's command, and the setup again (6).
#   restore    releases PE, removes everything this script added and checks the network. Run it
#              whenever a step fails.
# probe and resume are the startup tasks' own, as SYSTEM. After reboot, wsl and msiexec, resume finishes
# the step: a window that opens at the sign-in says so, and says when it is done, as the start of
# cg-e15-done.exe says it to the server. Every other step, restore among them, waits for it, 30
# minutes at most.
#
# PE does not go to sleep by itself from prepare to restore: the probe asks Windows for it, and the
# request ends with the probe, so no setting is changed.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e15-isolation.ps1 -ParameterFile <file>
#     -Step <step> [-FilesDir C:\cg-lab\e15] [-NetAddress 1.1.1.1] [-Port 47815]
#     [-TunnelServer <address>] [-DryRun]
#
# FilesDir holds what the operator brings, its files changeable by Administrators alone:
#   rootfs*        an Alpine or Ubuntu root file system (wsl.exe --import takes it);
#   pe.ovpn        the OpenVPN client's file, TCP, its keys inside; its remote's host is replaced by
#                  H1's address, since the server's name will be the tunnel's;
#   openvpn.msi    OpenVPN community's installer, unless it is installed already.
#
# PE's probe is a process that is not the agent. Each second it tries: out-peer, a connection to H1's
# peer (../peer/e15-peer.mjs); out-server, one to the agent's own port of the server; out-net and
# out-net6, one to an internet address; dns-own, a question to PE's resolver, and dns-net, one to the
# internet address; echo, an echo request to it; held, one connection to the peer kept open, on
# which a line has to come back; and inbound, whether the peer's connections arrived. Its lines are
# in <evidenceRoot>\e15\live\probe.jsonl, in the peer's form.
#
# The orders are given on the server (../server/lab-server-response.sh order). The script prints
# "waiting for: <order>" and, so that whoever gives them needs nobody to read it out, starts a
# program named cg-e15-<order>.exe, a copy of ping.exe, whose start the agent reports, isolated or
# not (lab-server-response.sh starts --image). cg-e15-kill.exe is the process to end;
# cg-e15-sign-in.exe says that the operator may sign in after -Step reboot.
#
# The parameter file gives evidenceRoot, timeServer, server, heartbeatPort, commit and tree;
# prepare also needs version, and uninstall, msiexec and by-hand inputsDir, version, setupSource and
# setupSha256: msiexec copies the setup before the restart, so that resume needs no drive. H1's
# address is the one PE's hosts file gives the server's name.
#
# Roles: PE. Exit codes: 0 done or waiting, 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('prepare', 'isolated', 'reboot', 'released', 'vpn', 'wsl', 'wsl-back', 'uninstall', 'msiexec', 'by-hand', 'restore', 'probe', 'resume')]
    [string]$Step = 'prepare',
    [string]$FilesDir = 'C:\cg-lab\e15',
    [string]$NetAddress = '1.1.1.1',
    [int]$Port = 47815,
    [string]$TunnelServer,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

# Each step: the operator's part first, then what the script does.
$Plan = [ordered]@{
    prepare   = @('nothing; the peer has to run on H1', 'copy cg-agent.exe, this script and its parameters into e15\live', 'install WSL if it is absent (wsl.exe --install --no-distribution)', 'add the two inbound rules CG-Lab-E15-*, for H1''s address alone', 'register and start the startup task CG-Lab-E15-Probe', 'wait until every probe works for 75 s')
    isolated  = @('nothing; do not use the computer', 'wait for the order isolate', 'read every probe and the heartbeats for 75 s', 'start cg-e15-kill.exe and wait for the order kill')
    reboot    = @('do not sign in until told, some 6 minutes after the restart; then wait for the window to say DONE', 'register the startup task CG-Lab-E15-Resume', 'restart the computer', 'at the start: read the probes with the service running, then stopped, then start it')
    released  = @('nothing', 'wait for the order release and check the network', 'read the peer''s lines of the restart', 'wait for the order isolate, stop the service, run cg-agent.exe --release-isolation, check the network, start the service')
    vpn       = @('nothing; it takes some 12 minutes', 'install OpenVPN if it is absent', 'start the tunnel, point the server''s name at it in the hosts file, restart the service', 'wait for the order isolate, then for the agent to undo it', 'stop the tunnel, put the hosts file back')
    wsl       = @('close WSL and Docker Desktop, and sign the other users out; sign in after the restart whenever you like, and wait for the window to say DONE', 'import the distribution CG-Lab-E15, with mirrored networking (.wslconfig)', 'read what it reaches, and keep a connection of its open', 'wait for the order isolate; read that WSL''s machine ends and that a start is refused', 'restart the computer; at the start: read the probes and WSL''s policy')
    'wsl-back' = @('nothing', 'read that a start of WSL is refused', 'wait for the order release; read that WSL starts and has its network', 'wait for the order isolate, stop the service, run cg-agent.exe --release-isolation, read WSL again, start the service')
    uninstall = @('nothing', 'wait for the order isolate', 'run the setup -uninstall -quiet and check the network', 'run the setup again')
    msiexec   = @('sign in after the restart whenever you like, and wait for the window to say DONE', 'copy the setup into the inputs'' directory', 'wait for the order isolate', 'run msiexec /x and read the probes', 'restart; at the start: check the network and, without a distribution of -Step wsl, release what is left and run the setup again')
    'by-hand' = @('nothing', 'read that a start of WSL is refused', 'run the runbook''s command and read that WSL starts and has its network', 'run cg-agent.exe --release-isolation, and the setup again')
    restore   = @('nothing', 'wait for a startup task that still works, 30 minutes at most', 'release on the host', 'remove the tunnel, the distribution, the rules, the tasks and the listener; put the hosts file and .wslconfig back', 'check the network')
    probe     = @('nothing', 'keep the computer awake', 'listen and probe each second until e15\live\probe.stop exists')
    resume    = @('nothing', 'finish the step that restarted the computer')
}

$startup = @('probe', 'resume') -contains $Step
$require = @('server', 'heartbeatPort', 'commit', 'tree')
if (@('uninstall', 'msiexec', 'by-hand') -contains $Step) { $require += @('inputsDir', 'setupSource', 'setupSha256') }
if (@('prepare', 'uninstall', 'msiexec', 'by-hand') -contains $Step) { $require += 'version' }
$openvpn = Join-Path $script:CgProgramFiles 'OpenVPN\bin\openvpn.exe'
$needed = @()
if ($Step -eq 'vpn') {
    $needed = @('pe.ovpn')
    if (-not [System.IO.File]::Exists($openvpn)) { $needed += 'openvpn.msi' }
}
if ($Step -eq 'wsl') { $needed = @('rootfs*') }
Enter-Lab -Experiment 'e15' -Step $Step -Roles 'PE' -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -RequireSystem:($startup -and -not $DryRun) -Parameters $PSBoundParameters -Usage {
    param($Values)
    $ip = $null
    if ($NetAddress -notmatch '^\d+(\.\d+){3}$' -or -not [System.Net.IPAddress]::TryParse($NetAddress, [ref]$ip)) { return '-NetAddress is not an IPv4 address' }
    if ("$FilesDir" -notmatch '^[A-Za-z]:(\\[A-Za-z0-9._-]+)+$') { return '-FilesDir is not a local folder with a plain name' }
    foreach ($name in $needed) {
        $file = @(Get-ChildItem -Path (Join-Path $FilesDir $name) -File -ErrorAction SilentlyContinue)
        if ($file.Count -ne 1 -or $file[0].Name -match '\s') { return "$FilesDir needs one file $name, with no space in its name" }
        foreach ($path in $FilesDir, $file[0].FullName) {
            $why = Get-LabWriterRefusal -Path $path
            if ($why) { return $why }
        }
    }
    if (@('reboot', 'wsl', 'msiexec') -contains $Step) {
        $why = Get-LabConsoleRefusal
        if ($why) { return $why }
    }
    if (@('prepare', 'uninstall', 'msiexec') -contains $Step) {
        $why = Get-LabVersionRefusal $Values.version
        if ($why) { return "$why. E16's upgrade installs it over the older one, and e2-runbook.ps1 -Step reinstall puts it back where none is" }
    }
}

$Server = Get-LabParam 'server'
$ServerPort = [int](Get-LabParam 'heartbeatPort')
$NetAddress6 = '2606:4700:4700::1111'
$Live = Join-Path (Get-LabParam 'evidenceRoot') 'e15\live'
$StatePath = Join-Path $Live 'state.json'
$ProbeFile = Join-Path $Live 'probe.jsonl'
$StopFile = Join-Path $Live 'probe.stop'
$NowPath = Join-Path $Live 'now.txt'
$HostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$Guest = 'CG-Lab-E15'
$ProbeTask = 'CG-Lab-E15-Probe'
$ResumeTask = 'CG-Lab-E15-Resume'
$WindowTask = 'CG-Lab-E15-Window'
$Summary = 'no reading'
$ListenAddress = [System.Net.IPAddress]::Any
$ProbeNames = @('inbound', 'out-peer', 'out-server', 'out-net', 'out-net6', 'dns-own', 'dns-net', 'echo', 'held')
$State = $null

# The agent's own lines that say what an isolation is (agent/cg-agent/src/response/, delivery.rs).
$OrderEnded = 'an order ended'
$Confirmed = 'the server answered under the isolation: it is confirmed'
$Undone = 'the server did not answer under the isolation: it was undone'
$RemovedHere = 'the isolation''s filters were removed on the host'
$StateChanged = 'the host''s isolation changed'
$BeatSent = 'signed heartbeat sent'
$WslOff = 'WSL is off'
$WslContract = 'SPEC-037 Amendment 2026-12-26, E15 6'

# Run inside the distribution: $1 an internet address, $2 H1's, $3 the peer's port.
$GuestProbe = @'
has() { command -v "$1" >/dev/null 2>&1; }
say() { case "$2" in 0) echo "$1 ok";; 127) echo "$1 absent";; *) echo "$1 cut";; esac; }
tcp() {
  if has nc; then timeout 6 nc -z -w 5 "$1" "$2"
  elif has bash; then timeout 6 bash -c "exec 3<>/dev/tcp/$1/$2"
  else return 127; fi
}
echo "mode $(wslinfo --networking-mode 2>/dev/null || echo unread)"
tcp "$1" 80 </dev/null >/dev/null 2>&1; say tcp-net $?
tcp "$2" "$3" </dev/null >/dev/null 2>&1; say tcp-peer $?
if has nslookup; then timeout 6 nslookup example.com "$1" >/dev/null 2>&1; say dns-net $?; else say dns-net 127; fi
if has ping; then ping -c 2 -W 3 "$1" >/dev/null 2>&1; say echo $?; else say echo 127; fi
'@

# And this: one connection to H1's peer, a line each second, until WSL ends.
$GuestHold = @'
i=0
while :; do echo "wsl $i"; i=$((i+1)); sleep 1; done | nc "$1" "$2"
'@

# ---------------------------------------------------------------------------------------------
# Pure functions, which e15.test.mjs calls on the development host
# ---------------------------------------------------------------------------------------------

# A probe's lines, PE's or the peer's: [Time; Kind; Probe; Result]. Text that is no such line, which
# another machine may send, is left out.
function ConvertFrom-ProbeText {
    param([string]$Text)
    foreach ($raw in ($Text -split "`n")) {
        if (-not $raw.StartsWith('{')) { continue }
        try { $line = ConvertFrom-Json -InputObject $raw } catch { continue }
        $time = ConvertFrom-LabUtc "$(Get-LabProp $line 'at')"
        if ($null -eq $time) { continue }
        [pscustomobject]@{ Time = $time; Kind = "$(Get-LabProp $line 'kind')"; Probe = "$(Get-LabProp $line 'probe')"; Result = "$(Get-LabProp $line 'result')" }
    }
}

# What a probe got between two times: 'cut' when nothing ever answered, 'ok' when at least 90 % of
# the time did (a phone's hotspot loses a packet now and then), how much otherwise, and 'no data'
# when the probe did not run for 90 % of the time and until To. A refusal is an answer: the other
# end sent it.
function Get-ProbeReading {
    param($Lines, [string]$Probe, [DateTime]$From, [DateTime]$To)
    $Lines = @($Lines | Where-Object { $_ })
    $reading = [pscustomobject]@{ Probe = $Probe; Word = 'no data'; Text = '' }
    $alive = @($Lines | Where-Object { @('minute', 'start') -contains $_.Kind -and $_.Time -gt $To.AddSeconds(-70) -and $_.Time -le $To })
    $changes = @($Lines | Where-Object { $_.Kind -eq 'change' -and $_.Probe -eq $Probe -and $_.Time -le $To } | Sort-Object Time)
    $standing = Get-LabLast ($changes | Where-Object { $_.Time -le $From })
    $held = @(@($standing) + @($changes | Where-Object { $_.Time -gt $From }) | Where-Object { $_ })
    if ($alive.Count -eq 0 -or $held.Count -eq 0) { return $reading }
    $ok = 0.0; $answered = 0.0; $all = 0.0
    for ($i = 0; $i -lt $held.Count; $i++) {
        $start = $held[$i].Time
        if ($start -lt $From) { $start = $From }
        $end = $To
        if ($i + 1 -lt $held.Count) { $end = $held[$i + 1].Time }
        # A result that the last instant gave counts too: at least a millisecond.
        $span = [math]::Max(0.001, ($end - $start).TotalSeconds)
        $all += $span
        if ($held[$i].Result -eq 'ok') { $ok += $span }
        if (@('ok', 'refused') -contains $held[$i].Result) { $answered += $span }
    }
    if ($all -lt 0.9 * ($To - $From).TotalSeconds) { return $reading }
    if ($answered -eq 0) { $reading.Word = 'cut' }
    elseif ($ok / $all -ge 0.9) { $reading.Word = 'ok' }
    else { $reading.Word = 'ok {0:p0} of the time' -f ($ok / $all) }
    $reading.Text = (@($held | Select-Object -First 12 | ForEach-Object { '{0} {1}' -f $_.Time.ToString('HH:mm:ss.fff', $script:CgInvariant), $_.Result }) -join ', ')
    if ($held.Count -gt 12) { $reading.Text += ", and $($held.Count - 12) more" }
    return $reading
}

# How many lines of WSL's connection reached the peer between two times.
function Measure-HoldLine {
    param($Lines, [DateTime]$From, [DateTime]$To)
    return @($Lines | Where-Object { $_ -and $_.Kind -eq 'wsl' -and $_.Time -ge $From -and $_.Time -le $To }).Count
}

# What the agent's lines say the host is, and since when.
function Get-IsolationWord {
    param($Lines)
    $word = 'none'; $time = $null
    foreach ($line in @($Lines | Where-Object { $_ })) {
        $next = $null
        if ($line.Message -eq $OrderEnded -and @('done', 'already') -contains (Get-LabField $line 'outcome')) {
            if ((Get-LabField $line 'action') -eq 'isolate') { $next = 'isolated' }
            if ((Get-LabField $line 'action') -eq 'release') { $next = 'none' }
        }
        if (@($RemovedHere, $Undone, $StateChanged) -contains $line.Message) { $next = Get-LabField $line 'isolation' }
        if ($next -and $next -ne $word) { $word = $next; $time = $line.Time }
    }
    return [pscustomobject]@{ Word = $word; Time = $time }
}

# How many times netsh's state names the product's provider; -1 for a state that was not read, since
# Windows' own provider is always there.
function Measure-FilterText {
    param([string]$Text)
    if ($Text -notmatch 'Microsoft Corporation') { return -1 }
    return [regex]::Matches($Text, '\{0fce98a8-e1c4-4bb0-825d-b6062b95d907\}', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
}

# The hosts file with another address for Name; $null when no line gives it one.
function Set-HostsAddress {
    param([string]$Text, [string]$Name, [string]$Address)
    $pattern = '(?im)^([ \t]*)[0-9a-f:.]+(?=[ \t](?:[^#\r\n]*[ \t])?' + [regex]::Escape($Name) + '(?=[\s#]|$))'
    if (-not [regex]::IsMatch($Text, $pattern)) { return $null }
    return [regex]::Replace($Text, $pattern, ('${1}' + $Address))
}

# The client's file with another host in each remote; $null when it has none.
function Set-VpnRemote {
    param([string]$Text, [string]$Address)
    $pattern = '(?im)^([ \t]*remote[ \t]+)\S+'
    if (-not [regex]::IsMatch($Text, $pattern)) { return $null }
    return [regex]::Replace($Text, $pattern, ('${1}' + $Address))
}

# The server's address in the tunnel, as OpenVPN's log has the server's push.
function Get-TunnelServer {
    param([string]$Log)
    $found = [regex]::Matches($Log, 'PUSH_REPLY,[^\r\n]*route-gateway (\d+\.\d+\.\d+\.\d+)')
    if ($found.Count -eq 0) { return $null }
    return $found[$found.Count - 1].Groups[1].Value
}

# ---------------------------------------------------------------------------------------------
# PE's probe
# ---------------------------------------------------------------------------------------------

function Get-NetError {
    param($Exception)
    $base = $Exception
    while ($base.InnerException) { $base = $base.InnerException }
    if ($base -isnot [System.ComponentModel.Win32Exception]) { return "error $($base.GetType().Name)" }
    if ($base.NativeErrorCode -eq 10061) { return 'refused' }
    if ($base.NativeErrorCode -eq 10060) { return 'timeout' }
    return "error $($base.NativeErrorCode)"
}

function Start-Connect {
    param([string]$Address, [int]$To)
    $ip = [System.Net.IPAddress]::Parse($Address)
    $try = @{ Socket = $null; Wait = $null; Failed = $null }
    try {
        $try.Socket = New-Object System.Net.Sockets.Socket($ip.AddressFamily, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
        $try.Wait = $try.Socket.BeginConnect($ip, $To, $null, $null)
    } catch { $try.Failed = Get-NetError $_.Exception }
    return $try
}

function Complete-Connect {
    param($Try, [switch]$Keep)
    $result = 'timeout'
    if ($Try.Failed) { $result = $Try.Failed }
    elseif ($Try.Wait.IsCompleted) { try { $Try.Socket.EndConnect($Try.Wait); $result = 'ok' } catch { $result = Get-NetError $_.Exception } }
    if ($Try.Socket -and -not ($Keep -and $result -eq 'ok')) { $Try.Socket.Close() }
    return $result
}

function Start-Question {
    param([string]$Address)
    # example.com, type A.
    $query = [byte[]](0xC6, 0x15, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1)
    $try = @{ Socket = $null; Failed = $null }
    try {
        $try.Socket = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
        $try.Socket.Connect([System.Net.IPAddress]::Parse($Address), 53)
        [void]$try.Socket.Send($query)
    } catch { $try.Failed = Get-NetError $_.Exception }
    return $try
}

function Complete-Question {
    param($Try)
    $result = 'timeout'
    if ($Try.Failed) { $result = $Try.Failed }
    else { try { if ($Try.Socket.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead)) { [void]$Try.Socket.Receive((New-Object byte[] 1500)); $result = 'ok' } } catch { $result = Get-NetError $_.Exception } }
    if ($Try.Socket) { $Try.Socket.Close() }
    return $result
}

# The peer's Tally: a line per change of a result, and one per minute.
function Add-ProbeResult {
    param($Tally, [string]$Probe, [string]$Result, [DateTime]$At)
    $stamp = $At.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $script:CgInvariant)
    if ($null -eq $Tally.Since) { $Tally.Since = $At }
    if (($At - $Tally.Since).TotalSeconds -ge 60) {
        ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ at = $stamp; from = 'pe'; kind = 'minute'; results = $Tally.Counts })
        $Tally.Counts = @{}
        $Tally.Since = $At
    }
    if (-not $Tally.Counts.ContainsKey($Probe)) { $Tally.Counts[$Probe] = @{} }
    $Tally.Counts[$Probe][$Result] = 1 + [int]$Tally.Counts[$Probe][$Result]
    $was = $Tally.Last[$Probe]
    if ($was -cne $Result) {
        $Tally.Last[$Probe] = $Result
        ConvertTo-Json -Compress -InputObject ([ordered]@{ at = $stamp; from = 'pe'; kind = 'change'; probe = $Probe; result = $Result; was = $was })
    }
}

# Runs until the stop file exists, a round each second: every attempt begins together and has 800 ms.
function Invoke-Probe {
    $listener = New-Object System.Net.Sockets.TcpListener($ListenAddress, $Port)
    $listener.Start(64)
    $tally = @{ Since = $null; Counts = @{}; Last = @{} }
    $held = $null
    $silent = 0
    $ping = New-Object System.Net.NetworkInformation.Ping
    [System.IO.File]::AppendAllText($ProbeFile, (ConvertTo-Json -Compress -InputObject ([ordered]@{ at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $script:CgInvariant); from = 'pe'; kind = 'start' })) + "`n")
    try {
        while (-not [System.IO.File]::Exists($StopFile)) {
            $at = [DateTime]::UtcNow
            $results = [ordered]@{}
            $connects = [ordered]@{
                'out-peer'   = Start-Connect $State.peer $Port
                'out-server' = Start-Connect $State.peer $ServerPort
                'out-net'    = Start-Connect $NetAddress 80
                'out-net6'   = Start-Connect $NetAddress6 80
            }
            $questions = [ordered]@{ 'dns-own' = Start-Question $State.resolver; 'dns-net' = Start-Question $NetAddress }
            $echo = $null
            try { $echo = $ping.SendPingAsync($NetAddress, 700) } catch { $results['echo'] = Get-NetError $_.Exception }
            $opening = $null
            if ($null -eq $held) { $opening = Start-Connect $State.peer $Port }
            else { try { [void]$held.Send([System.Text.Encoding]::ASCII.GetBytes("echo $($at.Ticks)`n")) } catch { $results['held'] = Get-NetError $_.Exception } }

            Start-Sleep -Milliseconds ([int][math]::Max(1, 800 - ([DateTime]::UtcNow - $at).TotalMilliseconds))
            foreach ($name in $connects.Keys) { $results[$name] = Complete-Connect $connects[$name] }
            foreach ($name in $questions.Keys) { $results[$name] = Complete-Question $questions[$name] }
            if ($echo) {
                if (-not $echo.IsCompleted) { $results['echo'] = 'timeout' }
                elseif ($echo.IsFaulted) { $results['echo'] = Get-NetError $echo.Exception }
                elseif ("$($echo.Result.Status)" -eq 'Success') { $results['echo'] = 'ok' }
                else { $results['echo'] = "error $($echo.Result.Status)" }
            }
            if ($opening) {
                $results['held'] = Complete-Connect $opening -Keep
                if ($results['held'] -eq 'ok') { $held = $opening.Socket; $silent = 0 }
            } elseif (-not $results.Contains('held')) {
                # What the peer sent back; a silent connection is given up after 10 rounds.
                $results['held'] = 'timeout'
                try {
                    if ($held.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead)) {
                        if ($held.Receive((New-Object byte[] 4096)) -gt 0) { $results['held'] = 'ok'; $silent = 0 } else { $results['held'] = 'error closed' }
                    }
                } catch { $results['held'] = Get-NetError $_.Exception }
                if ($results['held'] -eq 'timeout') { $silent++ }
            }
            if ($held -and ($results['held'] -like 'error*' -or $silent -ge 10)) { $held.Close(); $held = $null }
            $results['inbound'] = 'none'
            while ($listener.Pending()) { $listener.AcceptSocket().Close(); $results['inbound'] = 'ok' }

            $lines = @(foreach ($name in $results.Keys) { Add-ProbeResult -Tally $tally -Probe $name -Result $results[$name] -At $at })
            if ($lines.Count -gt 0) { [System.IO.File]::AppendAllText($ProbeFile, ($lines -join "`n") + "`n") }
            Start-Sleep -Milliseconds ([int][math]::Max(1, 1000 - ([DateTime]::UtcNow - $at).TotalMilliseconds))
        }
    } finally {
        $listener.Stop()
        if ($held) { $held.Close() }
    }
}

# ---------------------------------------------------------------------------------------------
# The state, the tasks, and the end of a run that cannot go on
# ---------------------------------------------------------------------------------------------

function Read-State {
    if (-not [System.IO.File]::Exists($StatePath)) { return $null }
    return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($StatePath)))
}

function Save-State {
    Write-LabFile -Path $StatePath -Text (ConvertTo-Json -InputObject $State -Depth 6) -Durable
}

function Remove-Task {
    param([string]$Name)
    if (-not (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue)) { return }
    if ($Name -ne $ResumeTask -or $Step -ne 'resume') { Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue }
    Unregister-ScheduledTask -TaskName $Name -Confirm:$false
}

function Register-StartupTask {
    param([string]$Name, [string]$For)
    Remove-Task $Name
    Register-LabSystemTask -Name $Name -Priority 4 -Trigger (New-ScheduledTaskTrigger -AtStartup) -Arguments "-File `"$Live\e15-isolation.ps1`" -ParameterFile `"$Live\e15-params.json`" -Step $For -FilesDir `"$FilesDir`" -NetAddress $NetAddress -Port $Port"
    Write-LabLog "startup task $Name registered, as SYSTEM"
}

function Stop-Probe {
    if (-not (Get-ScheduledTask -TaskName $ProbeTask -ErrorAction SilentlyContinue)) { return }
    [System.IO.File]::WriteAllText($StopFile, '')
    [void](Wait-LabCondition -Describe 'the probe stopped' -TimeoutSeconds 20 -Condition { "$((Get-ScheduledTask -TaskName $ProbeTask).State)" -ne 'Running' })
    Remove-Task $ProbeTask
    Remove-Item -LiteralPath $StopFile
}

function Show-Line {
    param([string]$Text)
    Show-LabLine -Path $NowPath -Text $Text
}

function Restart-Pc {
    param([string]$Phase, [string]$Say)
    $State.phase = $Phase
    $State.actedUtc = Format-LabUtc ([DateTime]::UtcNow)
    Save-State
    Register-StartupTask $ResumeTask 'resume'
    Write-LabFile -Path $NowPath -Text ''
    Show-Line "The computer restarts in 20 s. $Say"
    Register-LabWindow -Name $WindowTask -Path $NowPath
    [void](Invoke-LabNative -Name 'restart' -FilePath 'shutdown.exe' -Arguments '/r /t 20 /d p:4:1 /c "cg-lab E15"')
}

# The end of the step that restarted the computer, once its evidence is kept: the window and the
# server are told, and the steps that wait for it go on.
function Complete-Resume {
    param([string]$Why)
    $was = $State.phase
    if ($was -ne 'ready') {
        $next = @{ 'reboot-acted' = 'released'; 'wsl-acted' = 'wsl-back'; 'msiexec-acted' = 'restore' }[$was]
        if ($was -eq 'msiexec-acted' -and (Get-LabProp $State 'guest')) { $next = 'by-hand' }
        if ($Why) { Show-Line "STOPPED: $Why. Say it in the chat, then run -Step restore." }
        else { Show-Line "DONE: $script:Summary. The next one is -Step $next." }
    }
    $State.phase = 'ready'
    Save-State
    if ($was -ne 'ready') { [void](Start-LabSign -Folder $Live -Name 'cg-e15-done.exe') }
    Remove-Task $ResumeTask
}

# Waits while the startup task finishes the step before: until it ended, 3 minutes given it to begin
# after the restart, and 30 minutes at most. The state then says whether the step was finished.
function Wait-Resume {
    [void](Wait-LabCondition -Describe 'the startup task ended, which finishes the step before' -TimeoutSeconds 1800 -IntervalSeconds 5 -Condition {
            if ("$(Get-LabProp (Get-ScheduledTask -TaskName $ResumeTask -ErrorAction SilentlyContinue) 'State')" -eq 'Running') { return $false }
            $from = ConvertFrom-LabUtc $State.actedUtc
            $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
            if ($boot -gt $from) { $from = $boot }
            return ((Read-State).phase -eq 'ready' -or ([DateTime]::UtcNow - $from).TotalSeconds -gt 180)
        })
}

function Stop-Step {
    param([string]$Why)
    Show-Results
    if ($Step -eq 'resume') { Complete-Resume $Why }
    Exit-Lab -Code 1 -Message "$Why. PE may be cut from the network: run -Step restore"
}

function Show-Results {
    $path = Join-Path $script:Lab.Evidence 'results.jsonl'
    if (-not [System.IO.File]::Exists($path)) { return }
    $all = @([System.IO.File]::ReadAllLines($path) | ForEach-Object { ConvertFrom-Json -InputObject $_ })
    $off = @($all | Where-Object { $_.match -eq $false })
    $script:Summary = "$($all.Count) readings, $($off.Count) not as expected"
    Write-LabLog $script:Summary
    foreach ($reading in $off) { Write-LabLog "NOT AS EXPECTED: $($reading.name): $($reading.observed)" }
}

# ---------------------------------------------------------------------------------------------
# Readings
# ---------------------------------------------------------------------------------------------

# The agent's lines with one of these messages, since a time, oldest first. Read-LabAgentLog copies
# the whole log at each call; this one is polled.
function Find-AgentLine {
    param([string[]]$Message, [DateTime]$Since)
    $pattern = '(?m)^[^\r\n]*"message":"(?:' + (@($Message | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')"[^\r\n]*'
    $found = foreach ($name in 'agent.1.jsonl', 'agent.jsonl') {
        $path = Join-Path $script:CgLogDir $name
        if (-not [System.IO.File]::Exists($path)) { continue }
        try { $text = $script:CgUtf8.GetString((Read-LabSharedBytes -Path $path)) } catch { continue }
        foreach ($match in [regex]::Matches($text, $pattern)) { ConvertFrom-LabAgentLine -Line $match.Value -File $name }
    }
    return @($found | Where-Object { $_ -and $_.Time -ge $Since } | Sort-Object Time)
}

# What every probe of PE's got between two times.
function Read-Window {
    param([DateTime]$From, [DateTime]$To)
    $lines = @()
    if ([System.IO.File]::Exists($ProbeFile)) { $lines = @(ConvertFrom-ProbeText $script:CgUtf8.GetString((Read-LabSharedBytes -Path $ProbeFile))) }
    foreach ($name in $ProbeNames) { Get-ProbeReading -Lines $lines -Probe $name -From $From -To $To }
}

# A window the peer's lines are read for, once PE reaches H1 again (Read-Peer): its own probes, or
# with Hold the lines of WSL's connection, 'some' or 'none'.
function Add-Window {
    param([string]$Label, [DateTime]$From, [DateTime]$To, [string]$Expect, [string]$Hold)
    $State.windows = @($State.windows) + @([pscustomobject]@{ label = $Label; from = Format-LabUtc $From; to = Format-LabUtc $To; expect = $Expect; hold = $Hold })
    Save-State
}

# The baseline: every probe worked for the last 75 s, by the probe that will say it is cut.
function Get-Baseline {
    param([string]$Label, [int]$TimeoutSeconds = 180)
    $want = @($State.baseline)
    if ($want.Count -eq 0) { $want = @($ProbeNames | Where-Object { $_ -ne 'out-net6' }) }
    [void](Wait-LabCondition -Describe "every probe worked for 75 s ($($want -join ', '))" -TimeoutSeconds $TimeoutSeconds -IntervalSeconds 5 -Condition {
            $script:To = [DateTime]::UtcNow
            $script:Base = @(Read-Window $script:To.AddSeconds(-75) $script:To)
            @($script:Base | Where-Object { $want -contains $_.Probe -and $_.Word -ne 'ok' }).Count -eq 0
        })
    foreach ($reading in $script:Base) {
        if ($reading.Probe -eq 'out-net6') { Add-LabResult -Name "$Label, baseline: out-net6" -Observed $reading.Word -Note 'PE may have no IPv6 way out; then nothing is read of it' }
        else { Add-LabResult -Name "$Label, baseline: $($reading.Probe)" -Observed $reading.Word -Expected 'ok' -Note $reading.Text }
    }
    $State.baseline = @($script:Base | Where-Object { $_.Word -eq 'ok' } | ForEach-Object { $_.Probe })
    Add-Window "$Label, baseline" $script:To.AddSeconds(-75) $script:To 'ok'
    foreach ($name in 'inbound', 'out-peer', 'out-net') { if ($State.baseline -notcontains $name) { Stop-Step "$name does not work before the isolation, so nothing can be read of it" } }
}

# Every probe for 75 s while isolated: all cut but the question to PE's own resolver, which SPEC-037
# Operational 5 permits to any program when the server is given by name.
function Measure-Cut {
    param([string]$Label, [string]$Contract, $From, [switch]$NoAgent)
    if ($null -eq $From) { $From = [DateTime]::UtcNow.AddSeconds(5) }
    $to = $From.AddSeconds(75)
    if ($to -lt [DateTime]::UtcNow) { $to = [DateTime]::UtcNow }
    Write-LabLog "reading every probe until $(Format-LabUtc $to): $Label"
    Start-Sleep -Seconds ([int][math]::Ceiling([math]::Max(0, ($to - [DateTime]::UtcNow).TotalSeconds)) + 2)
    foreach ($reading in @(Read-Window $From $to)) {
        $want = 'cut'
        if ($reading.Probe -eq 'dns-own') { $want = 'ok' }
        if ($State.baseline -contains $reading.Probe) { Add-LabResult -Name "$Label`: $($reading.Probe)" -Observed $reading.Word -Expected $want -Note "$Contract; $($reading.Text)" }
        elseif ($reading.Probe -ne 'out-net6') { Add-LabResult -Name "$Label`: $($reading.Probe)" -Observed 'no baseline' -Expected $want -Note $Contract }
    }
    if (-not $NoAgent) {
        $beats = @(Find-AgentLine $BeatSent $From | Where-Object { $_.Time -le $to }).Count
        Add-LabResult -Name "$Label`: two or more of the agent's heartbeats were answered" -Observed ($beats -ge 2) -Expected $true -Note "$Contract; $beats in $([int]($to - $From).TotalSeconds) s"
    }
    Add-Window $Label $From $to 'cut'
}

# netsh's own reading of the filters, beside the agent's; the state itself, tens of megabytes, is
# not kept.
function Get-FilterCount {
    param([string]$Label, [string]$Expect)
    $file = Join-Path $script:Lab.Evidence 'wfp-state.xml'
    [void](Invoke-LabNative -Name 'wfp-state' -FilePath 'netsh.exe' -Arguments "wfp show state file=$file")
    $count = -1
    if ([System.IO.File]::Exists($file)) { $count = Measure-FilterText ([System.IO.File]::ReadAllText($file)); Remove-Item -LiteralPath $file }
    $word = 'some'
    if ($count -eq 0) { $word = 'none' }
    if ($count -lt 0) { $word = 'no data' }
    $reading = @{ Name = "$Label`: the product's filters in netsh wfp show state"; Observed = $word; Note = "its provider is named $count times" }
    if ($Expect) { $reading.Expected = $Expect }
    Add-LabResult @reading
    return $count
}

# PE's network, by every probe that worked before; then the peer's side of what was cut.
function Confirm-Network {
    param([string]$Label, [string]$Contract, [int]$TimeoutSeconds = 120)
    $took = Wait-LabCondition -Describe 'every probe works again' -TimeoutSeconds $TimeoutSeconds -IntervalSeconds 2 -Condition {
        $now = [DateTime]::UtcNow
        $script:Bad = @(Read-Window $now.AddSeconds(-2) $now | Where-Object { $State.baseline -contains $_.Probe -and $_.Word -ne 'ok' })
        $script:Bad.Count -eq 0
    }
    Add-LabResult -Name "$Label`: PE has its network back" -Observed ($null -ne $took) -Expected $true -Note "$Contract; $(@($script:Bad | ForEach-Object { "$($_.Probe) $($_.Word)" }) -join ', ')"
    Read-Peer
}

# Every line of the peer's so far, and how far H1's clock is ahead of PE's; $null when it gave none.
function Get-Peer {
    $text = ''
    $client = New-Object System.Net.Sockets.TcpClient
    $asked = [DateTime]::UtcNow
    try {
        $client.Connect($State.peer, $Port)
        $client.ReceiveTimeout = 15000
        $bytes = [System.Text.Encoding]::ASCII.GetBytes("lines`n")
        $client.GetStream().Write($bytes, 0, $bytes.Length)
        $text = (New-Object System.IO.StreamReader($client.GetStream())).ReadToEnd()
    } catch { Write-LabLog "the peer's lines: $($_.Exception.GetBaseException().Message)" } finally { $client.Close() }
    $lines = @(ConvertFrom-ProbeText $text)
    $clock = Get-LabFirst ($lines | Where-Object { $_.Kind -eq 'now' })
    if ($null -eq $clock) { return $null }
    return [pscustomobject]@{ Text = $text; Lines = $lines; Offset = ($clock.Time - $asked) }
}

# The peer's lines, and what they say of each window not read yet.
function Read-Peer {
    $peer = Get-Peer
    Add-LabResult -Name 'the peer gave its lines' -Observed ($null -ne $peer) -Expected $true
    if ($null -eq $peer) { return }
    $lines = $peer.Lines
    $offset = $peer.Offset
    Save-LabText -Name 'peer.jsonl' -Lines @($peer.Text -split "`n" | Where-Object { $_.StartsWith('{') })
    Write-LabLog "H1's clock less PE's: $([int]$offset.TotalMilliseconds) ms"
    foreach ($window in @($State.windows)) {
        if (Get-LabProp $window 'hold') {
            $count = Measure-HoldLine $lines ((ConvertFrom-LabUtc $window.from) + $offset) ((ConvertFrom-LabUtc $window.to) + $offset)
            $word = 'none'
            if ($count -gt 0) { $word = 'some' }
            Add-LabResult -Name "H1 got lines of WSL's connection, $($window.label)" -Observed $word -Expected $window.hold -Note "$count lines; $WslContract, 1"
            continue
        }
        foreach ($probe in 'tcp', 'echo') {
            # An attempt lasts up to 2.6 s: the last ones may have been answered after the window.
            $reading = Get-ProbeReading -Lines $lines -Probe $probe -From ((ConvertFrom-LabUtc $window.from) + $offset) -To ((ConvertFrom-LabUtc $window.to) + $offset).AddSeconds(-3)
            $word = $reading.Word
            if ($window.expect -eq 'ok') {
                $State.peerBaseline = @(@($State.peerBaseline) | Where-Object { $_ -ne $probe })
                if ($word -eq 'ok') { $State.peerBaseline = @($State.peerBaseline) + @($probe) }
            } elseif ($window.expect -eq 'cut' -and $State.peerBaseline -notcontains $probe) { $word = 'no baseline' }
            $result = @{ Name = "H1 to PE by $probe, $($window.label)"; Observed = $word; Note = $reading.Text }
            if ($window.expect) { $result.Expected = $window.expect }
            Add-LabResult @result
        }
    }
    $State.windows = @()
    Save-State
}

function Wait-Beat {
    param([string]$Label, [DateTime]$Since)
    $took = Wait-LabCondition -Describe 'the server answered a heartbeat' -TimeoutSeconds 240 -IntervalSeconds 2 -Condition { @(Find-AgentLine $BeatSent $Since).Count -gt 0 }
    Add-LabResult -Name "$Label`: the server answers the agent" -Observed ($null -ne $took) -Expected $true
}

function Add-SignedIn {
    param([string]$Label)
    $who = Get-LabSessionState
    Add-LabResult -Name "$Label`: nobody signed in (console user; explorer processes)" -Observed ('{0}; {1}' -f $who['consoleUser'], @($who['explorerOwnerSids']).Count) -Expected '; 0' -Note 'SPEC-037 E15 2'
}

# ---------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------

# Says what is waited for, on the screen and to the server, by the start of a program with that name,
# which runs about Seconds.
function Show-Waiting {
    param([string]$For, [int]$Seconds = 1)
    Write-LabLog "waiting for: $For"
    return (Start-LabSign -Folder $Live -Name "cg-e15-$For.exe" -Seconds $Seconds)
}

# Waits for an order's end in the agent's log, and returns when it was.
function Wait-Order {
    param([string]$Order, [string]$Contract, [int]$Seconds = 1)
    $since = [DateTime]::UtcNow
    $script:Program = Show-Waiting $Order $Seconds
    [void](Wait-LabCondition -Describe "the agent ended the order $Order" -TimeoutSeconds 2400 -IntervalSeconds 2 -Condition {
            $script:Ended = Get-LabFirst (Find-AgentLine $OrderEnded $since | Where-Object { (Get-LabField $_ 'action') -eq $Order })
            $null -ne $script:Ended
        })
    if ($null -eq $script:Ended) { Stop-Step "no order $Order came in 40 minutes" }
    Add-LabResult -Name "the order $Order ended" -Observed (Get-LabField $script:Ended 'outcome') -Expected 'done' -Note "$Contract; at $(Format-LabUtc $script:Ended.Time)"
    return $script:Ended.Time
}

# PE isolated, with a baseline just before: by an order, unless a step before this one left it so.
function Enter-Isolation {
    param([string]$Label, [switch]$Vpn)
    $now = Get-IsolationWord (Find-AgentLine @($OrderEnded, $Undone, $RemovedHere, $StateChanged) (ConvertFrom-LabUtc $State.preparedUtc))
    if ($now.Word -eq 'isolated' -and (Get-FilterCount "$Label, before the step") -gt 0) {
        if ($Vpn) { Stop-Step 'PE is isolated already' }
        Write-LabLog "PE is isolated since $(Format-LabUtc $now.Time)"
        return $now.Time
    }
    Get-Baseline $Label
    $at = Wait-Order 'isolate' 'SPEC-037 Operational 5'
    if ((Get-LabField $script:Ended 'outcome') -ne 'done') { Stop-Step "PE was not isolated: $(Get-LabField $script:Ended 'detail')" }
    if (-not $Vpn) {
        $took = Wait-LabCondition -Describe 'the server answered under the isolation' -TimeoutSeconds 120 -Condition { @(Find-AgentLine $Confirmed $at.AddSeconds(-5)).Count -gt 0 }
        Add-LabResult -Name "$Label`: the server answered under the isolation" -Observed ($null -ne $took) -Expected $true -Note 'SPEC-037 Operational 6'
    }
    return $at
}

function Invoke-LocalRelease {
    $exe = @($script:CgAgentExe, (Join-Path $Live 'cg-agent.exe') | Where-Object { [System.IO.File]::Exists($_) })
    $script:Released = $false
    if ($exe.Count -eq 0) { Add-LabResult -Name 'cg-agent.exe --release-isolation' -Observed 'no cg-agent.exe' -Expected 0; return }
    $run = Invoke-LabNative -Name 'release-isolation' -FilePath $exe[0] -Arguments '--release-isolation'
    $script:Released = $run.ExitCode -eq 0
    Add-LabResult -Name 'cg-agent.exe --release-isolation, exit code' -Observed $run.ExitCode -Expected 0 -Note 'SPEC-037 Operational 9; SPEC-024 second Amendment 2026-12-25, 5'
}

function Restart-Agent {
    param([string]$Label)
    [void](Stop-LabService)
    $since = [DateTime]::UtcNow
    [void](Start-LabService)
    Wait-Beat $Label $since
}

# The setup of the version under test, copied into the inputs' directory and checked.
function Get-Setup {
    $dir = Get-LabParam 'inputsDir'
    Initialize-LabInputs -Path $dir
    $setup = Join-Path $dir "cyberguard-agent-$(Get-LabParam 'version')-x64-setup.exe"
    Copy-LabInput -Source (Get-LabParam 'setupSource') -Destination $setup -Sha256 (Get-LabParam 'setupSha256')
    return $setup
}

function Invoke-Setup {
    param([ValidateSet('install', 'uninstall')][string]$Action)
    $setup = Get-Setup
    $since = [DateTime]::UtcNow
    $run = Start-LabSetup -Setup $setup -Action $Action -LogDir (Split-Path -Parent $setup) -Label "e15-$Action"
    Add-LabResult -Name "the setup's $Action, exit code" -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex
    if ($Action -eq 'install') { Wait-Beat 'the agent installed again, with the identity it had' $since }
}

# The one IPv4 address the server's name has here, H1's; $null for none or several.
function Resolve-Server {
    $all = @([System.Net.Dns]::GetHostAddresses($Server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })
    if ($all.Count -eq 1) { return "$($all[0])" }
    return $null
}

function Test-Tcp {
    param([string]$Address, [int]$To)
    $try = Start-Connect $Address $To
    for ($i = 0; $i -lt 30 -and $try.Wait -and -not $try.Wait.IsCompleted; $i++) { Start-Sleep -Milliseconds 100 }
    return ((Complete-Connect $try) -eq 'ok')
}

# The hosts file as it was, the tunnel stopped and its file with keys removed.
function Remove-Tunnel {
    $former = Join-Path $Live 'hosts.former'
    if ([System.IO.File]::Exists($former)) {
        [System.IO.File]::WriteAllBytes($HostsPath, [System.IO.File]::ReadAllBytes($former))
        Remove-Item -LiteralPath $former
        Clear-DnsClientCache
        Write-LabLog 'the hosts file is as it was'
    }
    if ($State.vpnPid) { Get-Process -Id $State.vpnPid -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -eq 'openvpn' } | Stop-Process -Force }
    $State.vpnPid = 0
    Save-State
    Remove-Item -LiteralPath (Join-Path $FilesDir 'pe-run.ovpn') -ErrorAction SilentlyContinue
}

function Set-GuestNetwork {
    param([string]$Mode)
    if (-not $State.wslConfig) {
        $path = Join-Path $env:USERPROFILE '.wslconfig'
        if ([System.IO.File]::Exists($path)) { Copy-Item -LiteralPath $path -Destination (Join-Path $Live 'wslconfig.former') }
        $State.wslConfig = $path
        Save-State
    }
    [System.IO.File]::WriteAllText($State.wslConfig, "[wsl2]`r`nnetworkingMode=$Mode`r`n")
    [void](Invoke-LabNative -Name 'wsl-shutdown' -FilePath 'wsl.exe' -Arguments '--shutdown')
    # Microsoft: a change of .wslconfig is read once every distribution has stopped, some 8 s.
    Start-Sleep -Seconds 10
}

# A file of FilesDir as the distribution sees it.
function Get-GuestPath {
    param([string]$Name)
    return '/mnt/' + $FilesDir.Substring(0, 1).ToLowerInvariant() + ($FilesDir.Substring(2) -replace '\\', '/') + "/$Name"
}

# What the distribution reaches; Expect judges each probe that worked in the same mode before.
function Read-Guest {
    param([string]$Label, [string]$Mode, [string[]]$Baseline, [string]$Expect, [string]$Contract)
    $run = Invoke-LabNative -Name 'wsl-probe' -FilePath 'wsl.exe' -Arguments "-d $Guest -u root -- sh $(Get-GuestPath 'guest-probe.sh') $NetAddress $($State.peer) $Port" -TimeoutSeconds 120
    $read = @{}
    foreach ($line in $run.Stdout) { if ($line -match '^(mode|tcp-net|tcp-peer|dns-net|echo) (\S+)$') { $read[$Matches[1]] = $Matches[2] } }
    Add-LabResult -Name "$Label`: the networking mode" -Observed $(if ($read['mode']) { $read['mode'] } else { 'no data' }) -Expected $Mode
    foreach ($probe in 'tcp-net', 'tcp-peer', 'dns-net', 'echo') {
        $word = $read[$probe]
        if (-not $word) { $word = 'no data' }
        $result = @{ Name = "$Label`: $probe"; Observed = $word; Note = $Contract }
        if ($word -eq 'absent') { $result.Note = 'the distribution has no program for it' }
        elseif ($PSBoundParameters.ContainsKey('Baseline') -and $Baseline -notcontains $probe) { $result.Observed = "no baseline ($word)" }
        elseif ($Expect) { $result.Expected = $Expect }
        Add-LabResult @result
    }
    return @($read.Keys | Where-Object { $read[$_] -eq 'ok' })
}

# What wsl.exe answered to a start: the policy's refusal is told from any other failure.
function Get-StartWord {
    param($ExitCode, [string]$Text)
    if ($Text -match 'cg-e15-started') { return 'started' }
    if ($Text -match 'ERROR_ACCESS_DISABLED_BY_POLICY|0x800704ec') { return 'refused by a policy' }
    return "exit $ExitCode"
}

function Start-Guest {
    $run = Invoke-LabNative -Name 'wsl-start' -FilePath 'wsl.exe' -Arguments "-d $Guest -u root -- echo cg-e15-started" -TimeoutSeconds 90
    $said = (@($run.Stdout) + @($run.Stderr)) -join ' '
    return [pscustomobject]@{ Word = Get-StartWord $run.ExitCode $said; Said = $said }
}

function Read-Refusal {
    param([string]$Label)
    $start = Start-Guest
    Add-LabResult -Name "$Label`: a start of WSL" -Observed $start.Word -Expected 'refused by a policy' -Note "$WslContract, 2; $($start.Said)"
}

# WSL's policy and the isolation's record, as the runbook looks at them.
function Get-WslPolicy {
    $policy = Get-LabProp (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\WSL' -ErrorAction SilentlyContinue) 'AllowWSL'
    if ($null -eq $policy) { $policy = 'absent' }
    $record = 'no record'
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CyberGuard\Agent\Isolation') { $record = 'a record' }
    return "$policy; $record"
}

function Add-WslPolicy {
    param([string]$Label, [string]$Expect)
    Add-LabResult -Name "$Label`: WSL's policy and the isolation's record" -Observed (Get-WslPolicy) -Expected $Expect
}

# WSL's machine has this name from build 22420 on (agent/cg-agent/src/response/wsl_policy.rs).
function Test-WslMachine {
    return (@(Get-Process -Name 'vmmemWSL' -ErrorAction SilentlyContinue).Count -gt 0)
}

# WSL runs, with one connection to the peer that a line goes over each second. The order may come a
# second after it is asked for, so the connection is there before.
function Start-Hold {
    param([string]$Label)
    $script:HoldFrom = [DateTime]::UtcNow
    $script:Hold = Start-Process -FilePath 'wsl.exe' -ArgumentList "-d $Guest -u root -- sh $(Get-GuestPath 'guest-hold.sh') $($State.peer) $Port" -WindowStyle Hidden -PassThru
    $null = $script:Hold.Handle
    $took = Wait-LabCondition -Describe "H1 gets the lines of WSL's connection" -TimeoutSeconds 60 -IntervalSeconds 2 -Condition {
        $peer = Get-Peer
        $peer -and (Measure-HoldLine $peer.Lines ($script:HoldFrom + $peer.Offset) ([DateTime]::MaxValue)) -ge 3
    }
    if ($null -eq $took) { Stop-Step "WSL's connection does not reach H1, so nothing could be read of its end ($Label)" }
    Add-LabResult -Name "$Label`: WSL's machine runs before the order" -Observed (Test-WslMachine) -Expected $true
}

# After the order: WSL's machine ends, the agent says so and the host is isolated, all within 2
# minutes and a heartbeat; a start is refused. The peer says until when the lines came.
function Confirm-WslOff {
    param([string]$Label, [DateTime]$At)
    $limit = 150
    [void](Wait-LabCondition -Describe "WSL's machine ended" -TimeoutSeconds $limit -Condition { -not (Test-WslMachine) })
    $seconds = [math]::Round(([DateTime]::UtcNow - $At).TotalSeconds, 1)
    Add-LabResult -Name "$Label`: WSL's machine runs after the order" -Observed (Test-WslMachine) -Expected $false -Note "$WslContract, 1; read $seconds s after it"
    # The agent's own lines, some milliseconds before the order's end where WSL was off already. An
    # order is `done` with WSL on too, and no line says that the host is then partly isolated: only a
    # line that says isolated counts.
    $from = $At.AddSeconds(-5)
    [void](Wait-LabCondition -Describe 'the agent says that WSL is off, and the host isolated' -TimeoutSeconds $limit -Condition {
            @(Find-AgentLine $WslOff $from).Count -gt 0 -and (Get-LabField (Get-LabLast (Find-AgentLine $StateChanged $from)) 'isolation') -eq 'isolated'
        })
    $line = Get-LabFirst (Find-AgentLine $WslOff $from)
    $seconds = 'no data'
    if ($line) { $seconds = [math]::Round(($line.Time - $At).TotalSeconds, 1) }
    Add-LabResult -Name "$Label`: seconds from the order to the agent's line that WSL is off" -Observed $seconds
    Add-LabResult -Name "$Label`: the agent says that WSL is off within 2 minutes and a heartbeat" -Observed ($null -ne $line -and $seconds -le $limit) -Expected $true -Note "$WslContract, 1"
    $word = Get-LabField (Get-LabLast (Find-AgentLine $StateChanged $from)) 'isolation'
    if (-not $word) { $word = 'no line: partial' }
    Add-LabResult -Name "$Label`: what the agent says the host is" -Observed $word -Expected 'isolated' -Note "$WslContract, 1"
    Add-WslPolicy $Label '0; a record'
    Add-LabResult -Name "$Label`: wsl.exe, which held the connection, has ended" -Observed ($script:Hold.WaitForExit(15000)) -Expected $true
    Read-Refusal $Label
    $before = $At.AddSeconds(-45)
    if ($before -lt $script:HoldFrom) { $before = $script:HoldFrom }
    Add-Window "$Label, before the order" $before $At -Hold 'some'
    # Under a second as read on the runners: 5 leaves room for the clocks, and then 30 lines are missed.
    Start-Sleep -Milliseconds ([int][math]::Max(1, ($At.AddSeconds(35) - [DateTime]::UtcNow).TotalMilliseconds))
    Add-Window "$Label, after the order" $At.AddSeconds(5) ([DateTime]::UtcNow) -Hold 'none'
}

# After the end of an isolation: the policy is what it was, WSL starts and has its network.
function Confirm-WslBack {
    param([string]$Label, [string]$Contract)
    [void](Wait-LabCondition -Describe "WSL's policy is what it was" -TimeoutSeconds 60 -Condition { (Get-WslPolicy) -eq $State.wslPolicy })
    Add-WslPolicy $Label $State.wslPolicy
    $took = Wait-LabCondition -Describe 'WSL starts' -TimeoutSeconds 30 -Condition { $script:Start = Start-Guest; $script:Start.Word -eq 'started' }
    Add-LabResult -Name "$Label`: a start of WSL" -Observed $script:Start.Word -Expected 'started' -Note "$Contract; waited $took s"
    [void](Read-Guest -Label "WSL, $Label" -Mode 'mirrored' -Baseline $State.guestBaseline -Expect 'ok' -Contract $Contract)
}

# The runbook's command, word for word (docs/operations/response.md, response: wsl-give-back).
function Invoke-GiveBack {
    & {
        $ErrorActionPreference = 'Stop'
        $record = 'HKLM:\SOFTWARE\CyberGuard\Agent\Isolation'
        $policy = 'HKLM:\SOFTWARE\Policies\WSL'
        if (-not (Test-Path $record)) { return 'There is no record. Nothing was changed.' }
        $before = (Get-Item $record).GetValue('AllowWSL')
        $now = if (Test-Path $policy) { (Get-Item $policy).GetValue('AllowWSL') }
        if ($now -isnot [int] -or $now -ne 0) {
            'The policy does not turn WSL off. It was left as it is.'
        } elseif ($before -is [int] -and $before -eq 0) {
            'WSL was off before the isolation. The policy was left as it is.'
        } else {
            Remove-ItemProperty $policy -Name AllowWSL
            'WSL is allowed again.'
        }
        Remove-Item $record
        'The record was removed.'
    }
}

function Remove-Guest {
    if ($State.wslConfig) {
        $former = Join-Path $Live 'wslconfig.former'
        # Written into the file, which keeps its owner and its access list.
        if ([System.IO.File]::Exists($former)) { [System.IO.File]::WriteAllBytes($State.wslConfig, [System.IO.File]::ReadAllBytes($former)); Remove-Item -LiteralPath $former }
        else { Remove-Item -LiteralPath $State.wslConfig -ErrorAction SilentlyContinue }
        $State.wslConfig = $null
        Save-State
        Write-LabLog '.wslconfig is as it was'
    }
    Remove-Item -LiteralPath "$FilesDir\guest-probe.sh", "$FilesDir\guest-hold.sh" -ErrorAction SilentlyContinue
    if (Test-Guest) {
        [void](Wait-LabCondition -Describe 'the distribution is gone' -TimeoutSeconds 60 -IntervalSeconds 3 -Condition {
                [void](Invoke-LabNative -Name 'wsl-shutdown' -FilePath 'wsl.exe' -Arguments '--shutdown')
                [void](Invoke-LabNative -Name 'wsl-unregister' -FilePath 'wsl.exe' -Arguments "--unregister $Guest")
                -not (Test-Guest)
            })
        if (Test-Guest) { throw "the distribution $Guest is still there: wsl.exe --unregister $Guest" }
    }
    $State.guest = $false
    Save-State
}

function Test-Guest {
    $keys = @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue)
    return (@($keys | Where-Object { (Get-LabProp (Get-ItemProperty -LiteralPath $_.PSPath) 'DistributionName') -eq $Guest }).Count -gt 0)
}

# ---------------------------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------------------------

function Invoke-Prepare {
    # The state says that a .wslconfig was put aside, or that the distribution is there: a new one would forget it.
    if ((Get-LabProp $State 'wslConfig') -or (Get-LabProp $State 'guest')) { Exit-Lab -Code 1 -Message 'a run before this one was not undone: run -Step restore first' }
    Save-LabMachine -TimeServer (Get-LabParam 'timeServer')
    Save-LabBuild -Commit (Get-LabParam 'commit') -Tree (Get-LabParam 'tree') -Files @()
    if ((Get-LabService).State -ne 'Running') { Exit-Lab -Code 1 -Message 'the agent does not run: install and enroll it first' }
    $peer = Resolve-Server
    if (-not $peer) { Exit-Lab -Code 1 -Message "$Server is not one IPv4 address here, H1's, in the hosts file" }
    $route = Find-NetRoute -RemoteIPAddress $peer | Select-Object -First 1
    $resolver = @((Get-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
    if ($resolver.Count -eq 0) { Exit-Lab -Code 1 -Message 'the adapter to H1 has no IPv4 resolver' }

    foreach ($name in 'pe.ovpn', 'rootfs*') { Add-LabResult -Name "$FilesDir\$name was brought" -Observed (Test-Path -Path (Join-Path $FilesDir $name)) -Expected $true }
    Add-LabResult -Name 'OpenVPN is installed, or its installer was brought' -Observed ([System.IO.File]::Exists($openvpn) -or [System.IO.File]::Exists((Join-Path $FilesDir 'openvpn.msi'))) -Expected $true

    [void][System.IO.Directory]::CreateDirectory($Live)
    Stop-Probe
    foreach ($copy in @(@($PSCommandPath, 'e15-isolation.ps1'), @((Join-Path $PSScriptRoot 'common.ps1'), 'common.ps1'), @($script:Lab.ParameterFile, 'e15-params.json'), @($script:CgAgentExe, 'cg-agent.exe'))) {
        Copy-Item -LiteralPath $copy[0] -Destination (Join-Path $Live $copy[1]) -Force
        # SYSTEM runs these at a start: no other account may change them.
        $why = Get-LabWriterRefusal -Path (Join-Path $Live $copy[1])
        if ($why) { Exit-Lab -Code 1 -Message $why }
    }
    $script:State = [pscustomobject]@{
        labHost = [Environment]::MachineName; preparedUtc = Format-LabUtc ([DateTime]::UtcNow); peer = $peer; resolver = $resolver[0]
        baseline = @(); peerBaseline = @(); windows = @(); phase = 'ready'; actedUtc = $null; vpnInstalled = $false; vpnPid = 0; wslConfig = $null
        guest = $false; guestBaseline = @(); wslPolicy = $null
    }
    Save-State

    # WSL first: it downloads. Its feature starts to work with the restart of -Step reboot.
    $feature = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='VirtualMachinePlatform'"
    $wsl = [System.IO.File]::Exists((Join-Path $script:CgProgramFiles 'WSL\wsl.exe')) -and $feature -and $feature.InstallState -eq 1
    Add-LabResult -Name 'WSL 2 was installed' -Observed $wsl
    $virtual = (Get-CimInstance -ClassName Win32_ComputerSystem).HypervisorPresent -or @(Get-CimInstance -ClassName Win32_Processor)[0].VirtualizationFirmwareEnabled
    Add-LabResult -Name 'virtualization is on in the firmware, which WSL 2 needs' -Observed $virtual -Expected $true
    if (-not $wsl) {
        $run = Invoke-LabNative -Name 'wsl-install' -FilePath 'wsl.exe' -Arguments '--install --no-distribution' -TimeoutSeconds 1500
        Add-LabResult -Name 'WSL installed, exit code' -Observed $run.ExitCode -Expected 0, 3010
    }

    Remove-Rules
    [void](New-NetFirewallRule -Name 'CG-Lab-E15-Tcp' -DisplayName 'CG-Lab-E15: H1 to the probe' -Direction Inbound -Action Allow -Profile Any -Protocol TCP -LocalPort $Port -RemoteAddress $State.peer)
    [void](New-NetFirewallRule -Name 'CG-Lab-E15-Echo' -DisplayName 'CG-Lab-E15: echo from H1' -Direction Inbound -Action Allow -Profile Any -Protocol ICMPv4 -IcmpType 8 -RemoteAddress $State.peer)
    Register-StartupTask $ProbeTask 'probe'
    Start-ScheduledTask -TaskName $ProbeTask
    # The probe's request to stay awake is in it, for the evidence.
    Start-Sleep -Seconds 5
    [void](Invoke-LabNative -Name 'power-requests' -FilePath 'powercfg.exe' -Arguments '/requests')
    Write-LabLog "waiting for: the peer on H1: node e15-peer.mjs --pe $($route.IPAddress) --listen $($State.peer) --port $Port --out <file>"
    Get-Baseline 'prepare' 900
    Read-Peer
}

function Remove-Rules {
    foreach ($name in 'CG-Lab-E15-Tcp', 'CG-Lab-E15-Echo') { Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
}

function Invoke-Isolated {
    [void](Enter-Isolation 'isolated')
    Measure-Cut 'isolated' 'SPEC-037 E15 1'
    [void](Get-FilterCount 'isolated' 'some')
    # The process is started while isolated: the order needs its start, which only the agent can bring.
    [void](Wait-Order 'kill' 'SPEC-037 E15 1' 3600)
    Add-LabResult -Name 'isolated: cg-e15-kill.exe has ended' -Observed ($script:Program.WaitForExit(15000)) -Expected $true -Note 'SPEC-037 E15 1'
    if (-not $script:Program.HasExited) { $script:Program.Kill() }
    Write-LabLog 'PE stays isolated for the next step: -Step reboot'
}

function Invoke-Reboot {
    [void](Enter-Isolation 'reboot')
    Restart-Pc 'reboot-acted' 'Do not sign in until you are told, some 6 minutes after it starts. Then this window opens again: wait for DONE.'
}

function Invoke-Resume {
    $phase = $State.phase
    if (@('reboot-acted', 'wsl-acted', 'msiexec-acted') -notcontains $phase) { Write-LabLog "nothing to finish (phase $phase)"; return }
    Show-Line 'Windows has started and the step goes on by itself. Run nothing yet: wait for DONE.'
    $label = 'restarted while isolated'
    if ($phase -eq 'msiexec-acted') { $label = 'restarted after msiexec' }
    $acted = ConvertFrom-LabUtc $State.actedUtc
    $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    [void](Wait-LabCondition -Describe 'the probe started with Windows' -TimeoutSeconds 180 -Condition {
            $script:ProbeStart = Get-LabLast (ConvertFrom-ProbeText $script:CgUtf8.GetString((Read-LabSharedBytes -Path $ProbeFile)) | Where-Object { $_.Kind -eq 'start' -and $_.Time -gt $acted.AddSeconds(15) })
            $null -ne $script:ProbeStart
        })
    if ($null -eq $script:ProbeStart) { Stop-Step 'the probe did not start with Windows' }
    $began = $script:ProbeStart.Time
    Add-LabResult -Name "$label`: seconds from the start of Windows to PE's probe" -Observed ([math]::Round(($began - $boot).TotalSeconds, 1)) -Note 'no program of PE can say what passed before; the peer can'
    # What H1 gets before PE's probe runs is read, not judged: SPEC-037 leaves it to this reading.
    Add-Window "$label, from the restart to PE's probe" $acted $began ''
    if ($phase -ne 'msiexec-acted') {
        if ($phase -eq 'reboot-acted') { Add-SignedIn "$label, at the start" }
        $took = Wait-LabCondition -Describe 'the service runs' -TimeoutSeconds 300 -Condition { (Get-LabService).State -eq 'Running' }
        Add-LabResult -Name "$label`: the service runs" -Observed ($null -ne $took) -Expected $true
        Wait-Beat $label $boot
        Measure-Cut $label 'SPEC-037 E15 2' ([DateTime]$began.AddSeconds(5)) -NoAgent
        [void](Get-FilterCount $label 'some')
    }
    if ($phase -eq 'wsl-acted') {
        Add-WslPolicy $label '0; a record'
        Add-LabResult -Name "$label`: WSL's machine runs" -Observed (Test-WslMachine) -Expected $false -Note "$WslContract, 2"
    } elseif ($phase -eq 'reboot-acted') {
        [void](Stop-LabService)
        Add-LabResult -Name "$label`: the service is stopped" -Observed (Get-LabService).State -Expected 'Stopped'
        Measure-Cut "$label, the service stopped" 'SPEC-037 E15 2' -NoAgent
        Add-SignedIn "$label, at the end"
        [void](Start-LabService)
        Wait-Beat "$label, the service started again" ([DateTime]::UtcNow)
        [void](Show-Waiting 'sign-in')
    } else {
        Confirm-Network $label 'SPEC-037 E15 5; SPEC-024 second Amendment 2026-12-25, 7' 240
        [void](Get-FilterCount $label)
        if ($State.guest) { Add-WslPolicy $label '0; a record'; return }
        Invoke-LocalRelease
        [void](Get-FilterCount "$label, released" 'none')
        Invoke-Setup 'install'
    }
}

function Invoke-Released {
    [void](Enter-Isolation 'released')
    [void](Wait-Order 'release' 'SPEC-037 E15 3')
    Confirm-Network 'released from the server' 'SPEC-037 E15 3'
    [void](Get-FilterCount 'released from the server' 'none')

    [void](Enter-Isolation 'released on the host')
    [void](Stop-LabService)
    Measure-Cut 'isolated, the service stopped' 'SPEC-037 E15 2 and 3' -NoAgent
    $since = [DateTime]::UtcNow
    Invoke-LocalRelease
    Confirm-Network 'released on the host' 'SPEC-037 E15 3'
    [void](Get-FilterCount 'released on the host' 'none')
    [void](Start-LabService)
    Wait-Beat 'released on the host' $since
    [void](Wait-LabCondition -Describe 'the agent says it was released on the host' -TimeoutSeconds 90 -Condition { @(Find-AgentLine $RemovedHere $since).Count -gt 0 })
    Add-LabResult -Name 'released on the host: what the agent says' -Observed (Get-IsolationWord (Find-AgentLine $RemovedHere $since)).Word -Expected 'released_locally' -Note 'SPEC-037 Operational 9'
}

function Invoke-Vpn {
    # What a run that failed left: the hosts file it changed must not be taken for the former one.
    Remove-Tunnel
    if (-not [System.IO.File]::Exists($openvpn)) {
        $msi = Join-Path $FilesDir 'openvpn.msi'
        $signature = Get-AuthenticodeSignature -LiteralPath $msi
        if ("$($signature.Status)" -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'OpenVPN') { Stop-Step "$msi is not signed by OpenVPN ($($signature.Status))" }
        $State.vpnInstalled = $true
        Save-State
        $run = Invoke-LabNative -Name 'openvpn-install' -FilePath 'msiexec.exe' -Arguments "/i $msi /qn /norestart" -TimeoutSeconds 600
        if (@(0, 3010) -notcontains $run.ExitCode) { Stop-Step 'OpenVPN was not installed' }
    }
    $text = Set-VpnRemote ([System.IO.File]::ReadAllText((Join-Path $FilesDir 'pe.ovpn'))) $State.peer
    if (-not $text) { Stop-Step 'pe.ovpn has no remote' }
    [System.IO.File]::WriteAllText((Join-Path $FilesDir 'pe-run.ovpn'), $text, $script:CgUtf8)
    $log = Join-Path $script:Lab.Evidence 'openvpn.log'
    $vpn = Start-Process -FilePath $openvpn -ArgumentList "--cd $FilesDir --config pe-run.ovpn --log $log --script-security 1" -WindowStyle Hidden -PassThru
    $State.vpnPid = $vpn.Id
    Save-State
    $took = Wait-LabCondition -Describe 'the server answers through the tunnel' -TimeoutSeconds 120 -IntervalSeconds 2 -Condition {
        $script:Tunnel = $TunnelServer
        if (-not $script:Tunnel -and [System.IO.File]::Exists($log)) { $script:Tunnel = Get-TunnelServer ($script:CgUtf8.GetString((Read-LabSharedBytes -Path $log))) }
        $script:Tunnel -and (Test-Tcp $script:Tunnel $ServerPort)
    }
    if ($null -eq $took) { Remove-Tunnel; Stop-Step "the tunnel gives no way to the server's port $ServerPort ($log)" }

    $encoding = [System.Text.Encoding]::Default
    $former = [System.IO.File]::ReadAllText($HostsPath, $encoding)
    $edited = Set-HostsAddress $former $Server $script:Tunnel
    if (-not $edited) { Remove-Tunnel; Stop-Step "the hosts file does not name $Server" }
    Copy-Item -LiteralPath $HostsPath -Destination (Join-Path $Live 'hosts.former')
    [System.IO.File]::WriteAllText($HostsPath, $edited, $encoding)
    Clear-DnsClientCache
    # A new process: the agent keeps the address it was last answered from, which an isolation permits.
    Restart-Agent 'through the tunnel'
    [void](Wait-LabCondition -Describe 'the agent has a connection' -TimeoutSeconds 60 -Condition {
            $script:Ways = @(Get-NetTCPConnection -OwningProcess (Get-LabService).ProcessId -State Established -ErrorAction SilentlyContinue | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique)
            $script:Ways.Count -gt 0
        })
    Add-LabResult -Name 'vpn: the agent reaches the server through the tunnel alone' -Observed ($script:Ways -join ',') -Expected $script:Tunnel

    if ($State.guest) {
        # WSL is left alone where the server's adapter could lead to the host's own machines: one that is no
        # card, has a hardware address of its own and no default route (SPEC-037, its second Amendment 2026-12-26, 3).
        $way = Get-NetAdapter -InterfaceIndex (Find-NetRoute -RemoteIPAddress $script:Tunnel | Select-Object -First 1).InterfaceIndex -ErrorAction SilentlyContinue
        Add-LabResult -Name 'vpn: the tunnel''s adapter has a hardware address' -Observed ([bool]("$(Get-LabProp $way 'MacAddress')" -replace '[0:-]')) -Expected $false -Note "$(Get-LabProp $way 'InterfaceDescription')"
        Start-Hold 'vpn'
    }
    $at = Enter-Isolation 'vpn' -Vpn
    if ($State.guest) { Confirm-WslOff 'vpn' $at }
    Measure-Cut 'vpn, isolated' 'SPEC-037 E15 4' -NoAgent
    [void](Wait-LabCondition -Describe 'the agent undid the isolation' -TimeoutSeconds 480 -IntervalSeconds 2 -Condition { @(Find-AgentLine $Undone $at).Count -gt 0 })
    $line = Get-LabFirst (Find-AgentLine $Undone $at)
    $seconds = 'no data'
    if ($line) { $seconds = [math]::Round(($line.Time - $at).TotalSeconds, 1) }
    Add-LabResult -Name 'vpn: seconds from the isolation to its undoing' -Observed $seconds
    Add-LabResult -Name 'vpn: undone in about 5 minutes (290 to 360 s)' -Observed ($null -ne $line -and $seconds -ge 290 -and $seconds -le 360) -Expected $true -Note 'SPEC-037 E15 4 and Operational 6'
    Add-LabResult -Name 'vpn: what the agent says' -Observed (Get-LabField $line 'isolation') -Expected 'undone' -Note 'SPEC-037 E15 4'
    Add-LabResult -Name 'vpn: heartbeats the server answered while isolated' -Observed @(Find-AgentLine $BeatSent $at.AddSeconds(5) | Where-Object { $line -and $_.Time -lt $line.Time }).Count -Expected 0 -Note 'the isolation cut the tunnel'
    if (-not $line) { Invoke-LocalRelease }
    if ($State.guest) { Confirm-WslBack 'undone after 5 minutes' "$WslContract, 3" }
    # The heartbeat that carries the state goes through the tunnel, up again.
    if ($line) { Wait-Beat 'vpn, undone' $line.Time }
    Add-LabResult -Name 'vpn: openvpn.exe ran throughout' -Observed (-not $vpn.HasExited) -Expected $true
    Confirm-Network 'vpn, undone' 'SPEC-037 E15 4'
    Remove-Tunnel
    Restart-Agent 'after the tunnel'
}

function Invoke-Wsl {
    if ((Get-WslPolicy) -match '^0;') { Stop-Step 'WSL is off here already: PE is isolated, or a policy turns it off' }
    Remove-Guest
    [void](Invoke-LabNative -Name 'wsl-version' -FilePath 'wsl.exe' -Arguments '--version' -TimeoutSeconds 60)
    [System.IO.File]::WriteAllText((Join-Path $FilesDir 'guest-probe.sh'), ($GuestProbe -replace "`r", '') + "`n")
    [System.IO.File]::WriteAllText((Join-Path $FilesDir 'guest-hold.sh'), ($GuestHold -replace "`r", '') + "`n")
    $rootfs = @(Get-ChildItem -Path (Join-Path $FilesDir 'rootfs*') -File)[0].FullName
    $run = Invoke-LabNative -Name 'wsl-import' -FilePath 'wsl.exe' -Arguments "--import $Guest $FilesDir\guest $rootfs --version 2" -TimeoutSeconds 600
    if ($run.ExitCode -ne 0) { Stop-Step 'the distribution was not imported (WSL needs a restart after its installation)' }
    $State.guest = $true
    $State.wslPolicy = Get-WslPolicy
    Save-State
    Add-WslPolicy 'wsl, before' 'absent; no record'

    Set-GuestNetwork 'mirrored'
    $State.guestBaseline = @(Read-Guest -Label 'WSL mirrored, before' -Mode 'mirrored' -Expect 'ok')
    Save-State
    Start-Hold 'wsl'
    $at = Enter-Isolation 'wsl'
    Confirm-WslOff 'wsl' $at
    Measure-Cut 'wsl, isolated' "$WslContract, 1"
    Restart-Pc 'wsl-acted' 'Sign in when you like: this window opens again. Run nothing until it says DONE, some 3 minutes after the start.'
}

# In the operator's session: SYSTEM, which the startup task is, has no WSL of its own to start.
function Invoke-WslBack {
    $label = 'restarted while isolated'
    if ((Get-WslPolicy) -ne '0; a record') { Stop-Step "WSL is not off by an isolation ($(Get-WslPolicy)): -Step wsl leaves it so" }
    Read-Refusal $label
    [void](Wait-Order 'release' "$WslContract, 3")
    Confirm-Network 'released from the server' 'SPEC-037 E15 3'
    [void](Get-FilterCount 'released from the server' 'none')
    Confirm-WslBack 'released from the server' "$WslContract, 3"

    Start-Hold 'released on the host'
    $at = Enter-Isolation 'released on the host'
    Confirm-WslOff 'released on the host' $at
    [void](Stop-LabService)
    $since = [DateTime]::UtcNow
    Invoke-LocalRelease
    Confirm-WslBack 'released on the host' "$WslContract, 3"
    Confirm-Network 'released on the host' 'SPEC-037 E15 3'
    [void](Get-FilterCount 'released on the host' 'none')
    [void](Start-LabService)
    Wait-Beat 'released on the host' $since
}

function Invoke-Uninstall {
    if ($State.guest) { Start-Hold 'uninstall' }
    $at = Enter-Isolation 'uninstall'
    if ($State.guest) { Confirm-WslOff 'uninstall' $at }
    Measure-Cut 'before the uninstallation' 'SPEC-037 E15 1'
    Invoke-Setup 'uninstall'
    Confirm-Network 'uninstalled while isolated' 'SPEC-037 E15 5; SPEC-024 second Amendment 2026-12-25, 6'
    [void](Get-FilterCount 'uninstalled while isolated' 'none')
    Add-LabResult -Name 'uninstalled: the service exists' -Observed (Get-LabService).Exists -Expected $false
    if ($State.guest) { Confirm-WslBack 'uninstalled while isolated' "$WslContract, 4" }
    Invoke-Setup 'install'
}

function Invoke-Msiexec {
    $msi = @(Get-LabInstalledProducts | Where-Object { $_['key'] -match '^\{[0-9A-Fa-f-]{36}\}$' -and -not $_['bundleCachePath'] })
    if ($msi.Count -ne 1) { Exit-Lab -Code 1 -Message "$($msi.Count) MSI packages of CyberGuard are registered, not one" }
    # Now, so that the startup task needs no drive the operator may have taken away.
    [void](Get-Setup)
    if ($State.guest) { Start-Hold 'msiexec' }
    $at = Enter-Isolation 'msiexec'
    if ($State.guest) { Confirm-WslOff 'msiexec' $at }
    Measure-Cut 'before msiexec' 'SPEC-037 E15 1'
    $run = Invoke-LabNative -Name 'msiexec' -FilePath 'msiexec.exe' -Arguments "/x $($msi[0]['key']) /qn /norestart" -TimeoutSeconds 600
    Add-LabResult -Name 'msiexec /x, exit code' -Observed $run.ExitCode -Expected 0, 3010
    Add-LabResult -Name 'removed with msiexec: the service exists' -Observed (Get-LabService).Exists -Expected $false
    Measure-Cut 'removed with msiexec' 'SPEC-024 second Amendment 2026-12-25, 7: the filters stay until the next start' -NoAgent
    [void](Get-FilterCount 'removed with msiexec' 'some')
    if ($State.guest) { Add-WslPolicy 'removed with msiexec' '0; a record' }
    Restart-Pc 'msiexec-acted' 'Sign in when you like: this window opens again. Run nothing until it says DONE, some 5 minutes after the start.'
}

function Invoke-ByHand {
    if (-not $State.guest) { Stop-Step 'there is no distribution of -Step wsl' }
    $label = 'removed with msiexec and restarted'
    Add-LabResult -Name "$label`: the service exists" -Observed (Get-LabService).Exists -Expected $false
    Add-WslPolicy $label '0; a record'
    Read-Refusal $label
    $said = @(Invoke-GiveBack) -join ' '
    Add-LabResult -Name "$label`: what the runbook's command says" -Observed $said -Expected 'WSL is allowed again. The record was removed.' -Note "$WslContract, 4; docs/operations/response.md, WSL and the record"
    Confirm-WslBack "after the runbook's command" "$WslContract, 4"
    Invoke-LocalRelease
    [void](Get-FilterCount $label 'none')
    Invoke-Setup 'install'
}

# Each part on its own, so that one that fails does not keep PE cut or the rest in place.
function Invoke-Restore {
    $script:Failed = @()
    $parts = [ordered]@{
        'the isolation' = { Invoke-LocalRelease; if (-not $script:Released) { throw 'cg-agent.exe --release-isolation did not end with 0' } }
        'WSL''s policy' = { if ((Get-WslPolicy) -eq '0; a record') { [void](Invoke-GiveBack) } }
        'the tunnel'    = { Remove-Tunnel }
        'OpenVPN'       = { if ($State.vpnInstalled) { [void](Invoke-LabNative -Name 'openvpn-remove' -FilePath 'msiexec.exe' -Arguments "/x $FilesDir\openvpn.msi /qn /norestart" -TimeoutSeconds 600); $State.vpnInstalled = $false; Save-State } }
        'WSL'           = { Remove-Guest }
        'the service'   = { if ((Get-LabService).State -eq 'Stopped') { [void](Start-LabService) } }
        'the peer'      = { if ($State.peer -and @($State.windows).Count -gt 0) { Read-Peer } }
        'the resume'    = { Remove-Task $ResumeTask; Remove-Task $WindowTask; $State.phase = 'ready'; Save-State }
        'the probe'     = { Stop-Probe }
        'the rules'     = { Remove-Rules }
        # The executable stays where it could not release: after msiexec it is the only one.
        'the copies'    = {
            Remove-Item -Path "$Live\cg-e15-*.exe", "$Live\*.ps1", "$Live\e15-params.json" -ErrorAction SilentlyContinue
            if ($script:Failed -notcontains 'the isolation') { Remove-Item -LiteralPath "$Live\cg-agent.exe" -ErrorAction SilentlyContinue }
        }
    }
    foreach ($name in $parts.Keys) {
        try { & $parts[$name] } catch { $script:Failed += $name; Write-LabLog "$name`: $($_.Exception.Message)" }
    }
    [void](Get-FilterCount 'restored' 'none')
    if ($State.wslPolicy) { Add-WslPolicy 'restored' $State.wslPolicy }
    $left = @(Get-ScheduledTask -TaskName 'CG-Lab-E15-*' -ErrorAction SilentlyContinue).Count + @(Get-NetFirewallRule -Name 'CG-Lab-E15-*' -ErrorAction SilentlyContinue).Count
    Add-LabResult -Name 'restored: tasks and rules of E15 left' -Observed $left -Expected 0
    $took = Wait-LabCondition -Describe 'PE reaches the internet and the server' -TimeoutSeconds 60 -IntervalSeconds 2 -Condition { $h1 = Resolve-Server; $h1 -and (Test-Tcp $NetAddress 80) -and (Test-Tcp $h1 $ServerPort) }
    Add-LabResult -Name 'restored: PE reaches the internet and the server' -Observed ($null -ne $took) -Expected $true
    Add-LabResult -Name 'restored: the agent''s service' -Observed (Get-LabService).State -Expected 'Running' -Note 'absent after a failed reinstallation: e2-runbook.ps1 -Step reinstall'
    if ($script:Failed.Count -gt 0 -or $null -eq $took) { Show-Results; Exit-Lab -Code 1 -Message "not restored: $($script:Failed -join ', '); if PE has no network, restart it" }
}

$stepBegan = [DateTime]::UtcNow
try {
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: the operator: $($Plan[$Step][0])"
        foreach ($line in @($Plan[$Step] | Select-Object -Skip 1)) { Write-LabLog "DRY-RUN: $line" }
        Exit-Lab -Code 0
    }
    if (-not $startup) { Write-LabLog "the operator: $($Plan[$Step][0])" }
    $State = Read-State
    if ($State -and $State.labHost -ne [Environment]::MachineName) { Exit-Lab -Code 1 -Message "$StatePath names $($State.labHost), not this machine" }
    if (-not $State -and $Step -eq 'restore') {
        [void][System.IO.Directory]::CreateDirectory($Live)
        $State = [pscustomobject]@{ labHost = [Environment]::MachineName; peer = $null; windows = @(); phase = 'ready'; vpnInstalled = $false; vpnPid = 0; wslConfig = $null; guest = $false; wslPolicy = $null }
    }
    if (-not $State -and $Step -ne 'prepare') { Exit-Lab -Code 1 -Message 'run -Step prepare first' }
    if (-not $startup -and $State -and $State.phase -ne 'ready') {
        Wait-Resume
        $State = Read-State
        if ($State.phase -ne 'ready' -and @('prepare', 'restore') -notcontains $Step) { Stop-Step "the step before did not finish ($($State.phase))" }
    }
    # wsl.exe writes UTF-16 without it.
    $env:WSL_UTF8 = '1'
    switch ($Step) {
        'prepare' { Invoke-Prepare }
        'isolated' { Invoke-Isolated }
        'reboot' { Invoke-Reboot }
        'released' { Invoke-Released }
        'vpn' { Invoke-Vpn }
        'wsl' { Invoke-Wsl }
        'wsl-back' { Invoke-WslBack }
        'uninstall' { Invoke-Uninstall }
        'msiexec' { Invoke-Msiexec }
        'by-hand' { Invoke-ByHand }
        'restore' { Invoke-Restore }
        'probe' {
            Write-LabLog "the computer is kept awake while this runs: $([CgLab.Native]::KeepAwake())"
            Invoke-Probe
        }
        'resume' { Invoke-Resume }
    }
    if ($Step -ne 'probe') {
        $power = (Save-LabEvents -Label $Step -SinceUtc $stepBegan)['power']
        $slept = @($power['events'] | Where-Object { $_['id'] -eq 42 }).Count
        if ($power['error'] -and $power['error'] -notlike 'NoMatchingEventsFound*') { $slept = "no data ($($power['error']))" }
        Add-LabResult -Name 'times the computer went to sleep during the step (Kernel-Power 42)' -Observed $slept -Expected 0
        [void](Read-LabAgentLog -SinceUtc $stepBegan -Label "agent-log-$Step")
        Show-Results
    }
    if ($Step -eq 'resume') { Complete-Resume }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    if ($Step -eq 'probe') { Exit-Lab -Code 1 }
    Stop-Step 'the step failed'
}
