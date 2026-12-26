# A throwaway probe: what WSL does when the policy AllowWSL goes to 0 and when it goes away.
#
# It belongs to a pull request that is closed without landing. It writes a policy of the computer,
# makes and removes WSL distributions, stops WSL's service, adds a firewall rule and runs tasks as
# SYSTEM, so it runs on a disposable hosted runner and nowhere else: it stops anywhere else.
#
# Each reading prints "PROBE <name>: <value> [at <ms> ms]", the time since the script's start.
# A time inside a value counts from just before the write of the policy it is about. The loops look
# about every 50 ms, so a time is that coarse. No value fails the job: the exit code is always 0.
param(
  [Parameter(Mandatory)] [string] $Rootfs,
  [Parameter(Mandatory)] [string] $RootfsSha256,
  # WSL's own package, for an image that does not carry it. Empty: the image's own is read.
  [string] $WslMsi = '',
  [string] $WslMsiSha256 = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
  throw 'this probe runs on a disposable hosted runner alone'
}

$env:WSL_UTF8 = '1'
$PolicyPath = 'SOFTWARE\Policies\WSL'
$PolicyName = 'AllowWSL'
$Guest = 'cg-probe'
$Guest1 = 'cg-probe-1'
$Wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
$Bash = Join-Path $env:SystemRoot 'System32\bash.exe'
$Work = Join-Path $env:RUNNER_TEMP 'wsl-policy'
$Archive = Join-Path $Work 'rootfs.tar.gz'
$null = New-Item -ItemType Directory -Force $Work

# No reading starts unless its usual worst ends before this minute, so that the job's own time-out
# is reached only where several waits of one reading go to their bounds.
$LastMinute = 22
# How long an end of WSL is watched. WSL's own bounds add up to more (30 s for its lock, 60 s for a
# distribution's answer, twice 30 s for the machine): a reading that reaches this says so.
$WatchSeconds = 180

# ---- Time and lines ------------------------------------------------------------------------------

# The performance counter: one clock for this process and for the tasks that run as SYSTEM.
function Get-Tick { [Diagnostics.Stopwatch]::GetTimestamp() }
function Get-Ms([long]$from, [long]$to) {
  [long](($to - $from) * 1000 / [Diagnostics.Stopwatch]::Frequency)
}
$Start = Get-Tick

function Write-Probe([string]$name, [string]$value) {
  Write-Host "PROBE ${name}: $value [at $(Get-Ms $Start (Get-Tick)) ms]"
}

# Runs one reading. What it throws is its value, and so is the lack of time for it.
function Invoke-Reading([string]$name, [double]$minutes, [scriptblock]$body) {
  $elapsed = (Get-Ms $Start (Get-Tick)) / 60000
  if ($elapsed + $minutes -gt $LastMinute) {
    Write-Probe $name 'not read: no time left'
    return
  }
  Write-Host "---- $name"
  try { & $body } catch {
    Write-Probe $name "not read, or not to its end: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
  }
}

# ---- Programs ------------------------------------------------------------------------------------

function ConvertTo-Line([IO.MemoryStream]$stream) {
  [byte[]]$bytes = $stream.ToArray()
  if ($bytes.Length -eq 0) { return '' }
  $encoding = if ($bytes -contains 0) { [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 }
  return ($encoding.GetString($bytes) -replace '\s+', ' ').Trim()
}

function Start-Child([string]$file, [string[]]$arguments, [string]$stdin) {
  $info = [Diagnostics.ProcessStartInfo]::new($file)
  foreach ($argument in $arguments) { $info.ArgumentList.Add($argument) }
  $info.UseShellExecute = $false
  $info.RedirectStandardInput = $true
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $started = Get-Tick
  $process = [Diagnostics.Process]::Start($info)
  $out = [IO.MemoryStream]::new()
  $err = [IO.MemoryStream]::new()
  $copies = [Threading.Tasks.Task[]]@(
    $process.StandardOutput.BaseStream.CopyToAsync($out),
    $process.StandardError.BaseStream.CopyToAsync($err))
  if ($stdin) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($stdin -replace "`r`n", "`n"))
    $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $process.StandardInput.BaseStream.Flush()
  }
  $process.StandardInput.Close()
  return [pscustomobject]@{ Process = $process; Started = $started; Out = $out; Err = $err; Copies = $copies }
}

# What a child that ended said. A program it left behind may hold its output open: half a second.
function Read-Child($child) {
  try { $null = [Threading.Tasks.Task]::WaitAll($child.Copies, 500) } catch { $null = $_ }
  $text = "$(ConvertTo-Line $child.Out) $(ConvertTo-Line $child.Err)".Trim()
  return [pscustomobject]@{ Exit = $child.Process.ExitCode; Text = $text }
}

function Stop-Child($child) {
  if ($null -eq $child) { return }
  try { if (-not $child.Process.HasExited) { $child.Process.Kill($true) } } catch { $null = $_ }
}

function Invoke-Child([string]$file, [string[]]$arguments, [int]$seconds, [string]$stdin) {
  $child = Start-Child $file $arguments $stdin
  $ended = $child.Process.WaitForExit($seconds * 1000)
  $ms = Get-Ms $child.Started (Get-Tick)
  if (-not $ended) {
    Stop-Child $child
    return [pscustomobject]@{ Exit = $null; Text = "did not end in $seconds s"; Ms = $ms }
  }
  $read = Read-Child $child
  return [pscustomobject]@{ Exit = $read.Exit; Text = $read.Text; Ms = $ms }
}

function Format-Result($result) {
  "exit $(if ($null -eq $result.Exit) { 'none' } else { $result.Exit }) in $($result.Ms) ms: ""$($result.Text)"""
}

# ---- SYSTEM --------------------------------------------------------------------------------------

$script:tasks = 0

# Starts a script as SYSTEM, from a scheduled task, and does not wait for it.
function Start-AsSystem([string]$body) {
  $script:tasks++
  $name = "cg-probe-$($script:tasks)"
  $file = Join-Path $Work "$name.ps1"
  $output = Join-Path $Work "$name.txt"
  $text = @"
`$ErrorActionPreference = 'Continue'
`$env:WSL_UTF8 = '1'
& {
$body
} *>&1 | Out-File -Width 4000 -Encoding utf8 '$output.part'
Move-Item '$output.part' '$output'
"@
  Set-Content -Path $file -Value $text -Encoding utf8BOM
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""$file"""
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $null = Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Force
  Start-ScheduledTask -TaskName $name
  return [pscustomobject]@{ Name = $name; Output = $output }
}

function Receive-AsSystem($task, [int]$seconds) {
  $since = Get-Tick
  while (-not (Test-Path $task.Output)) {
    if ((Get-Ms $since (Get-Tick)) -gt $seconds * 1000) { throw "the task as SYSTEM did not end in $seconds s" }
    Start-Sleep -Milliseconds 50
  }
  $lines = @(Get-Content $task.Output)
  Unregister-ScheduledTask -TaskName $task.Name -Confirm:$false
  return $lines
}

# ---- The policy ----------------------------------------------------------------------------------

function Get-Policy {
  $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($PolicyPath)
  if ($null -eq $key) { return 'the key is absent' }
  try {
    $names = @($key.GetValueNames())
    if ($names -notcontains $PolicyName) { return "the key is there with $($names.Count) values, $PolicyName is absent" }
    return "$PolicyName is $($key.GetValueKind($PolicyName)) ""$($key.GetValue($PolicyName))"""
  } finally { $key.Dispose() }
}

# Each write gives back the moment just before it.
function Set-Policy($value, [string]$kind) {
  $at = Get-Tick
  $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($PolicyPath)
  try { $key.SetValue($PolicyName, $value, [Microsoft.Win32.RegistryValueKind]$kind) } finally { $key.Dispose() }
  return $at
}

function Remove-Policy([bool]$withKey) {
  $at = Get-Tick
  $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($PolicyPath, $true)
  if ($null -ne $key) {
    try { $key.DeleteValue($PolicyName, $false) } finally { $key.Dispose() }
    if ($withKey) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($PolicyPath, $false) }
  }
  return $at
}

# The same two writes, as SYSTEM. The line "WRITTEN <tick>" carries the moment just before.
$SetAsSystem = @"
`$at = [Diagnostics.Stopwatch]::GetTimestamp()
`$key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('$PolicyPath')
`$key.SetValue('$PolicyName', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
`$key.Dispose()
"WRITTEN `$at"
"@
$RemoveAsSystem = @"
`$at = [Diagnostics.Stopwatch]::GetTimestamp()
`$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('$PolicyPath', `$true)
`$key.DeleteValue('$PolicyName', `$false)
`$key.Dispose()
"WRITTEN `$at"
"@

function Read-WrittenAt($task) {
  $lines = Receive-AsSystem $task 60
  foreach ($line in $lines) { if ($line -match '^WRITTEN (\d+)') { return [long]$Matches[1] } }
  throw "the task as SYSTEM did not write: $($lines -join ' ')"
}

# ---- WSL's service and machine -------------------------------------------------------------------

function Get-ServiceLine {
  $services = @(Get-CimInstance Win32_Service -Filter "Name='WSLService' OR Name='LxssManager'")
  if ($services.Count -eq 0) { return 'no service of WSL' }
  return ($services | ForEach-Object { "$($_.Name) $($_.State), $($_.StartMode), process $($_.ProcessId)" }) -join '; '
}

# The machines that ran before WSL was used are other programs'.
$OtherMachines = @([Diagnostics.Process]::GetProcesses() | Where-Object { $_.ProcessName -like 'vmmem*' } | ForEach-Object { $_.Id })

function Get-Machine {
  [Diagnostics.Process]::GetProcesses() |
    Where-Object { $_.ProcessName -like 'vmmem*' -and $OtherMachines -notcontains $_.Id } |
    ForEach-Object { [pscustomobject]@{ Id = $_.Id; Name = $_.ProcessName } }
}

# The programs of a WSL 1 distribution that a process list shows. Alpine's are all one, busybox.
function Get-GuestProgram {
  [Diagnostics.Process]::GetProcesses() | Where-Object { $_.ProcessName -in 'nc', 'busybox' } |
    ForEach-Object { [pscustomobject]@{ Id = $_.Id; Name = $_.ProcessName } }
}

# ---- The distribution's own programs -------------------------------------------------------------

# Numbered lines over one open connection, five a second so that its end is known to 0.2 s.
$SendScript = @'
#!/bin/sh
# $1 and $2: where to. $3: "ignore" for one that ignores the signals that would end it.
[ "$3" = ignore ] && trap '' HUP INT QUIT TERM
i=0
while :; do echo "$i"; i=$((i+1)); sleep 0.2; done | nc "$1" "$2"
'@

# Every processor busy and a disk that never rests, by programs that ignore the signals too.
$BusyScript = @'
#!/bin/sh
trap '' HUP INT QUIT TERM
n=$(nproc)
while [ "$n" -gt 0 ]; do ( while :; do :; done ) & n=$((n-1)); done
while :; do dd if=/dev/zero of=/root/busy.bin bs=1M count=512 2>/dev/null; done
'@

# One file that reaches the disk and, after it, one that nothing asks to.
$FilesScript = @'
#!/bin/sh
head -c 4194304 /dev/urandom > "/root/synced-$1"
sync "/root/synced-$1"
head -c 4194304 /dev/urandom > "/root/unsynced-$1"
sha256sum "/root/synced-$1" "/root/unsynced-$1"
'@

# What is there afterwards: the two files, the digest of the system's own, what the disk said.
$LookScript = @'
#!/bin/sh
for f in "/root/synced-$1" "/root/unsynced-$1"; do
  if [ -f "$f" ]; then sha256sum "$f"; echo "size $f $(wc -c < "$f")"; else echo "absent $f"; fi
done
echo "system $(find /bin /lib /sbin /usr -xdev -type f | sort | xargs sha256sum | sha256sum | cut -c1-64)"
echo "kernel $(dmesg 2>/dev/null | grep -i ext4 | grep -i -E 'recover|error|orphan' | head -n 5)"
'@

function Install-Programs([string]$distribution) {
  $programs = @{ send = $SendScript; busy = $BusyScript; files = $FilesScript; look = $LookScript }
  foreach ($name in $programs.Keys) {
    $wrote = Invoke-Child $Wsl @('-d', $distribution, '-e', '/usr/bin/tee', "/root/$name.sh") 60 $programs[$name]
    if ($wrote.Exit -ne 0) { throw "the program $name was not written: $(Format-Result $wrote)" }
  }
}

# A distribution made from the archive, bounded and tried again as rust-ci's own step does.
function New-Distribution([string]$name, [string]$version) {
  $folder = Join-Path $Work $name
  foreach ($try in 1..3) {
    $import = Invoke-Child $Wsl @('--import', $name, $folder, $Archive, '--version', $version) 90
    Write-Probe "make.$name.import" "try ${try}: $(Format-Result $import)"
    if ($import.Exit -eq 0) {
      $run = Invoke-Child $Wsl @('-d', $name, '-e', '/bin/uname', '-a') 60
      Write-Probe "make.$name.run" "try ${try}: $(Format-Result $run)"
      if ($run.Exit -eq 0) { Install-Programs $name; return $true }
    }
    $null = Invoke-Child $Wsl @('--shutdown') 30
    $null = Invoke-Child $Wsl @('--unregister', $name) 30
  }
  return $false
}

# ---- The connection ------------------------------------------------------------------------------

# The listener of one reading: it takes one connection and notes when each line came.
$ListenerBody = {
  param($state)
  try {
    $client = $state.Server.AcceptTcpClient()
    $state.Client = $client
    $reader = [IO.StreamReader]::new($client.GetStream())
    while ($null -ne ($line = $reader.ReadLine())) {
      $state.LastAt = [Diagnostics.Stopwatch]::GetTimestamp()
      $state.Last = $line
      $state.Lines = $state.Lines + 1
    }
    $state.End = 'closed by the distribution'
  } catch { $state.End = "ended with an error: $($_.Exception.Message)" }
  $state.EndAt = [Diagnostics.Stopwatch]::GetTimestamp()
}
$script:listeners = 0

# No outside host echoes to a stranger for as long as this needs, so the lines go to the runner's
# own address; or to its adapter toward WSL, where that one is not reached.
function Get-ListenAddress {
  $udp = [Net.Sockets.UdpClient]::new()
  try {
    # No packet leaves: this asks which address the default route takes.
    $udp.Connect('192.0.2.1', 9)
    [pscustomobject]@{ Name = "the runner's own address"; Address = "$($udp.Client.LocalEndPoint.Address)" }
  } catch { $null = $_ } finally { $udp.Dispose() }
  Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like '*WSL*' } |
    ForEach-Object { [pscustomobject]@{ Name = "the runner's adapter toward WSL"; Address = $_.IPAddress } }
}

function Stop-Connection($connection) {
  if ($null -eq $connection) { return }
  Stop-Child $connection.Child
  try { $connection.State.Server.Stop() } catch { $null = $_ }
  try { if ($connection.State.Client) { $connection.State.Client.Dispose() } } catch { $null = $_ }
}

function Start-Connection([string]$reading, [string]$distribution, [string]$how) {
  $script:listeners++
  $port = 47100 + $script:listeners
  $server = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $port)
  $server.Start()
  $state = [hashtable]::Synchronized(@{ Server = $server; Client = $null; Lines = 0; Last = ''; LastAt = 0; End = $null; EndAt = 0 })
  $null = Start-ThreadJob -ScriptBlock $ListenerBody -ArgumentList $state -ThrottleLimit 40
  # The adapter toward WSL is there once the machine runs.
  $null = Invoke-Child $Wsl @('-d', $distribution, '-e', '/bin/true') 60
  foreach ($to in @(Get-ListenAddress)) {
    $child = Start-Child $Wsl @('-d', $distribution, '-e', '/bin/sh', '/root/send.sh', $to.Address, "$port", $how)
    $since = Get-Tick
    while ($state.Lines -lt 5 -and (Get-Ms $since (Get-Tick)) -lt 15000 -and -not $child.Process.HasExited) { Start-Sleep -Milliseconds 50 }
    if ($state.Lines -ge 5) {
      Write-Probe "$reading.connection" "lines arrive at $($to.Name)"
      return [pscustomobject]@{ State = $state; Child = $child }
    }
    Write-Probe "$reading.connection" "no lines at $($to.Name)"
    Stop-Child $child
  }
  $server.Stop()
  throw 'the distribution reached no address of the runner'
}

# ---- The end of WSL ------------------------------------------------------------------------------

# Writes the policy with $write and watches what ends, and when. The write gives back its moment, or
# a task as SYSTEM whose output holds it: the watch is on before that task writes. Gives back the
# moment of the write.
function Watch-End([string]$reading, [string]$distribution, $connection, [scriptblock]$write) {
  $machine = @(Get-Machine)
  # A WSL 1 distribution has no machine: its programs are processes of the host.
  $programs = @(Get-GuestProgram)
  $machineGone = $null; $programsGone = $null; $clientGone = $null; $listGone = $null
  $lists = @(); $list = $null
  $since = Get-Tick
  $written = & $write
  while ((Get-Ms $since (Get-Tick)) -lt $WatchSeconds * 1000) {
    if ($null -eq $machineGone -and $machine.Count) {
      $left = @(Get-Machine | Where-Object { $machine.Id -contains $_.Id })
      if ($left.Count -eq 0) { $machineGone = Get-Tick }
    }
    if ($null -eq $programsGone -and $programs.Count) {
      $left = @(Get-GuestProgram | Where-Object { $programs.Id -contains $_.Id })
      if ($left.Count -eq 0) { $programsGone = Get-Tick }
    }
    if ($null -eq $clientGone -and $connection.Child.Process.HasExited) { $clientGone = Get-Tick }
    # One listing after another. One may wait for the end itself, so none is waited for here.
    if ($null -eq $listGone) {
      if ($null -eq $list) { $list = Start-Child $Wsl @('--list', '--running') }
      elseif ($list.Process.HasExited) {
        $ended = Get-Tick
        $read = Read-Child $list
        $lists += [pscustomobject]@{ Asked = $list.Started; Ended = $ended; Exit = $read.Exit; Text = $read.Text }
        if ($read.Exit -ne 0 -or $read.Text -notlike "*$distribution*") { $listGone = $ended }
        $list = $null
      }
    }
    if ($null -ne $clientGone -and $null -ne $listGone -and
      ($null -ne $machineGone -or $machine.Count -eq 0) -and
      ($null -ne $programsGone -or $programs.Count -eq 0)) { break }
    Start-Sleep -Milliseconds 40
  }
  Stop-Child $list
  if ($written -isnot [long]) { $written = Read-WrittenAt $written }
  # What was on its way when all the rest had ended.
  Start-Sleep -Milliseconds 1500

  $say = { param($tick) if ($null -eq $tick) { "not in $WatchSeconds s" } else { "$(Get-Ms $written $tick) ms after the write" } }
  $state = $connection.State
  Write-Probe "$reading.last-line" "number $($state.Last), $(& $say $state.LastAt)"
  $how = if ($state.End) { "$($state.End), $(& $say $state.EndAt)" } else { 'never closed: the lines just stop' }
  Write-Probe "$reading.connection-end" $how
  if ($machine.Count) {
    Write-Probe "$reading.machine-gone" "$($machine.Name -join ', '): $(& $say $machineGone)"
  } else { Write-Probe "$reading.machine-gone" 'there was no machine' }
  if ($programs.Count) { Write-Probe "$reading.programs-gone" "$($programs.Name -join ', '), processes of the host: $(& $say $programsGone)" }
  elseif ($machine.Count -eq 0) { Write-Probe "$reading.programs-gone" 'the process list showed none of its programs' }
  if ($null -eq $clientGone) { Write-Probe "$reading.window" "the user's wsl.exe: not in $WatchSeconds s" }
  else {
    $client = Read-Child $connection.Child
    Write-Probe "$reading.window" "the user's wsl.exe: $(& $say $clientGone), exit $($client.Exit): ""$($client.Text)"""
  }
  Write-Probe "$reading.list" "empty or refused: $(& $say $listGone), after $($lists.Count) listings"
  if ($lists.Count) {
    $last = $lists[-1]
    Write-Probe "$reading.list-last" "asked $(Get-Ms $written $last.Asked) ms after the write, took $(Get-Ms $last.Asked $last.Ended) ms, exit $($last.Exit): ""$($last.Text)"""
  }
  $now = @(Get-Machine)
  Write-Probe "$reading.machine-now" "$(if ($now.Count) { $now.Name -join ', ' } else { 'none' })"
  return $written
}

# What a user gets while the policy is 0.
function Read-Refusals([string]$reading, [string]$distribution) {
  $commands = [ordered]@{
    'wsl -d' = @($Wsl, '-d', $distribution, '-e', '/bin/true')
    'bash.exe' = @($Bash, '-c', 'true')
    'wsl --import' = @($Wsl, '--import', 'cg-probe-refused', (Join-Path $Work 'refused'), $Archive, '--version', '2')
    'wsl --shutdown' = @($Wsl, '--shutdown')
  }
  foreach ($name in $commands.Keys) {
    $file, $arguments = $commands[$name]
    if (-not (Test-Path $file)) { Write-Probe "$reading.refused.$name" 'the program is not there'; continue }
    Write-Probe "$reading.refused.$name" (Format-Result (Invoke-Child $file $arguments 30))
  }
}

# ---- The way back --------------------------------------------------------------------------------

# Lifts the policy with $lift and starts the distribution, again and again, until it starts.
function Watch-Return([string]$reading, [string]$distribution, [scriptblock]$lift) {
  $service = Get-ServiceLine
  $since = Get-Tick
  $lifted = & $lift
  $refused = 0; $lastRefusal = $null; $first = $null; $firstEnded = $null
  while ((Get-Ms $since (Get-Tick)) -lt 60000) {
    $asked = Get-Tick
    $run = Invoke-Child $Wsl @('-d', $distribution, '-e', '/bin/true') 45
    if ($run.Exit -eq 0) { $first = $asked; $firstEnded = Get-Tick; break }
    $refused++; $lastRefusal = $run
    Start-Sleep -Milliseconds 50
  }
  if ($lifted -isnot [long]) { $lifted = Read-WrittenAt $lifted }
  if ($null -eq $first) { Write-Probe "$reading.works-again" "not in 60 s, $refused tries, the last: $(Format-Result $lastRefusal)" }
  else {
    Write-Probe "$reading.works-again" "asked $(Get-Ms $lifted $first) ms after the policy went, ran by $(Get-Ms $lifted $firstEnded) ms, after $refused refused"
    if ($refused) { Write-Probe "$reading.last-refusal" (Format-Result $lastRefusal) }
  }
  Write-Probe "$reading.service" "before: $service; after: $(Get-ServiceLine)"
}

function Get-Digests([string]$text) {
  $digests = @{}
  foreach ($match in [regex]::Matches($text, '([0-9a-f]{64}) (/root/\S+)')) { $digests[$match.Groups[2].Value] = $match.Groups[1].Value }
  return $digests
}

function Read-Files([string]$reading, [string]$distribution, [string]$mark, [string]$before, [string]$systemBefore) {
  $look = Invoke-Child $Wsl @('-d', $distribution, '-e', '/bin/sh', '/root/look.sh', $mark) 60
  if ($look.Exit -ne 0) { Write-Probe "$reading.files" "not read: $(Format-Result $look)"; return }
  $was = Get-Digests $before
  $is = Get-Digests $look.Text
  foreach ($kind in 'synced', 'unsynced') {
    $file = "/root/$kind-$mark"
    $size = if ($look.Text -match "size $file (\d+)") { $Matches[1] } else { 'none' }
    $value = if (-not $was[$file]) { 'not read: it was not written' }
    elseif (-not $is[$file]) { 'absent' }
    elseif ($is[$file] -eq $was[$file]) { 'whole' }
    else { "changed, $size bytes of 4194304" }
    Write-Probe "$reading.file-$kind" $value
  }
  $system = if ($look.Text -match 'system ([0-9a-f]{64})') { $Matches[1] } else { 'none' }
  Write-Probe "$reading.system-files" "$(if ($system -eq $systemBefore) { 'whole' } else { "the digest was $systemBefore and is $system" })"
  $kernel = if ($look.Text -match 'kernel ?(.*)$') { $Matches[1] } else { '' }
  Write-Probe "$reading.disk" "what the kernel said of a recovery or an error: ""$kernel"""
}

function Get-SystemDigest([string]$distribution) {
  $look = Invoke-Child $Wsl @('-d', $distribution, '-e', '/bin/sh', '/root/look.sh', 'none') 60
  if ($look.Text -match 'system ([0-9a-f]{64})') { return $Matches[1] }
  throw "the system's digest was not read: $(Format-Result $look)"
}

# One whole round: a connection, two files, the policy to 0, what ends, what is refused, the policy
# away, what comes back.
function Read-Round([string]$reading, [string]$distribution, [scriptblock]$write, [scriptblock]$lift, [bool]$busy) {
  $system = Get-SystemDigest $distribution
  $connection = $null; $load = $null
  try {
    $connection = Start-Connection $reading $distribution $(if ($busy) { 'ignore' } else { 'plain' })
    if ($busy) {
      $load = Start-Child $Wsl @('-d', $distribution, '-e', '/bin/sh', '/root/busy.sh')
      Start-Sleep -Seconds 8
      Write-Probe "$reading.load" "$(if ($load.Process.HasExited) { "it ended: $((Read-Child $load).Text)" } else { 'it runs' })"
    }
    $files = Invoke-Child $Wsl @('-d', $distribution, '-e', '/bin/sh', '/root/files.sh', $reading) 60
    $filesAt = Get-Tick
    if ($files.Exit -ne 0) { Write-Probe "$reading.files" "not written: $(Format-Result $files)" }
    Write-Probe "$reading.policy-before" (Get-Policy)
    $written = Watch-End $reading $distribution $connection $write
    Write-Probe "$reading.files-written" "$(Get-Ms $filesAt $written) ms before the policy"
    Write-Probe "$reading.policy" (Get-Policy)
    Read-Refusals $reading $distribution
  } finally {
    Stop-Connection $connection
    Stop-Child $load
    Watch-Return $reading $distribution $lift
  }
  Read-Files $reading $distribution $reading $files.Text $system
}

# ---- The readings --------------------------------------------------------------------------------

try {
  Invoke-Reading 'facts' 1 {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Write-Probe 'windows' "$($version.ProductName) $($version.DisplayVersion), build $($version.CurrentBuildNumber).$($version.UBR)"
    Write-Probe 'account' "elevated administrator: $elevated; SYSTEM: $($id.IsSystem); session $([Diagnostics.Process]::GetCurrentProcess().SessionId)"
    Write-Probe 'policy-at-start' (Get-Policy)
    Write-Probe 'wsl-version' (Format-Result (Invoke-Child $Wsl @('--version') 30))
    Write-Probe 'service-at-start' (Get-ServiceLine)
    Write-Probe 'machines-of-others' "$($OtherMachines.Count)"
  }

  if ($WslMsi) {
    Invoke-Reading 'package' 6 {
      $msi = Join-Path $Work 'wsl.msi'
      $got = Invoke-Child 'curl.exe' @('-sSfL', '--retry', '5', '--retry-all-errors', '-o', $msi, $WslMsi) 180
      if ($got.Exit -ne 0) { throw "WSL's package was not downloaded: $(Format-Result $got)" }
      $read = (Get-FileHash -Algorithm SHA256 $msi).Hash
      if ($read -ne $WslMsiSha256) { throw "the digest of WSL's package is $read" }
      Write-Probe 'package' (Format-Result (Invoke-Child 'msiexec.exe' @('/i', $msi, '/qn', '/norestart') 180))
      Write-Probe 'package.wsl-version' (Format-Result (Invoke-Child $Wsl @('--version') 30))
      Write-Probe 'package.service' (Get-ServiceLine)
    }
    # An inbox wsl.exe that does not know the package: the package's own is used.
    $own = Join-Path $env:ProgramFiles 'WSL\wsl.exe'
    if ((Test-Path $own) -and (Invoke-Child $Wsl @('--version') 30).Exit -ne 0) {
      $Wsl = $own
      Write-Probe 'package.program' "System32's wsl.exe does not answer --version: the package's own is used"
    }
  }

  $made = $false
  Invoke-Reading 'make' 12 {
    $got = Invoke-Child 'curl.exe' @('-sSfL', '--retry', '5', '--retry-all-errors', '-o', $Archive, $Rootfs) 120
    if ($got.Exit -ne 0) { throw "the distribution was not downloaded: $(Format-Result $got)" }
    $read = (Get-FileHash -Algorithm SHA256 $Archive).Hash
    if ($read -ne $RootfsSha256) { throw "the distribution's digest is $read" }
    $null = New-NetFirewallRule -DisplayName 'cg-probe' -Direction Inbound -Action Allow -Protocol TCP -LocalPort '47100-47199'
    $script:made = New-Distribution $Guest '2'
    Write-Probe 'make' "WSL 2 starts here: $($script:made)"
  }

  if ($made) {
    Invoke-Reading 'machine' 3 {
      $holder = Start-Child $Wsl @('-d', $Guest, '-e', '/bin/sleep', '120')
      try {
        Start-Sleep -Seconds 3
        $seen = @(Get-Machine)
        Write-Probe 'machine.name' "$(if ($seen.Count) { $seen.Name -join ', ' } else { 'none seen by the administrator' })"
        $hcs = Get-Command hcsdiag.exe -ErrorAction SilentlyContinue
        if ($hcs) { Write-Probe 'machine.hcsdiag' (Format-Result (Invoke-Child $hcs.Source @('list') 30)) }
        $asSystem = Receive-AsSystem (Start-AsSystem @'
"account: $([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
"process list: $((Get-Process | Where-Object { $_.ProcessName -like 'vmmem*' } | ForEach-Object { $_.ProcessName }) -join ', ')"
"tasklist: $((tasklist.exe /fo csv /nh | Select-String 'vmmem') -join '; ')"
$said = (& wsl.exe --shutdown) -join ' '
"wsl --shutdown: exit $LASTEXITCODE, $said"
'@) 60
        foreach ($line in $asSystem) { if ($line.Trim()) { Write-Probe 'machine.as-system' $line.Trim() } }
        Write-Probe 'machine.after-shutdown-as-system' "$(@(Get-Machine).Count) running"
      } finally { Stop-Child $holder }
    }

    Invoke-Reading 'systemd' 1 {
      $look = Invoke-Child $Wsl @('-d', $Guest, '-e', '/bin/ls', '-d', '/lib/systemd/systemd', '/usr/lib/systemd/systemd') 30
      if ($look.Text -match '(^| )/(usr/)?lib/systemd/systemd( |$)') { Write-Probe 'systemd' "the image has it, and this probe does not turn it on: $($look.Text)" }
      else { Write-Probe 'systemd' 'not read: the image has none' }
    }

    # An administrator writes, and neither the key nor the value was there.
    Invoke-Reading 'round1' 8 {
      $null = Remove-Policy $true
      Read-Round 'round1' $Guest { Set-Policy 0 'DWord' } { Remove-Policy $true } $false
    }

    # SYSTEM writes, and the key was there without the value.
    Invoke-Reading 'round2-system' 8 {
      [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($PolicyPath).Dispose()
      Read-Round 'round2-system' $Guest { Start-AsSystem $SetAsSystem } { Start-AsSystem $RemoveAsSystem } $false
    }

    # A distribution that ignores the end, busy.
    Invoke-Reading 'busy' 8 {
      Read-Round 'busy' $Guest { Set-Policy 0 'DWord' } { Remove-Policy $true } $true
    }

    # Values that are not the documented ones.
    foreach ($case in @(
        @{ Name = 'type-text-0'; Value = '0'; Kind = 'String' },
        @{ Name = 'value-2'; Value = 2; Kind = 'DWord' })) {
      Invoke-Reading $case.Name 2 {
        $connection = $null
        try {
          $connection = Start-Connection $case.Name $Guest 'plain'
          $at = Set-Policy $case.Value $case.Kind
          Start-Sleep -Seconds 15
          Write-Probe "$($case.Name).policy" (Get-Policy)
          Write-Probe "$($case.Name).connection-after" "the last line came $(Get-Ms $at $connection.State.LastAt) ms after the write, of $(Get-Ms $at (Get-Tick)) ms"
          Write-Probe "$($case.Name).new" (Format-Result (Invoke-Child $Wsl @('-d', $Guest, '-e', '/bin/true') 60))
        } finally {
          Stop-Connection $connection
          $null = Remove-Policy $true
        }
      }
    }

    # The value comes while WSL's service does not run; a distribution is started after it.
    Invoke-Reading 'service-stopped' 4 {
      $null = Invoke-Child $Wsl @('--shutdown') 60
      Write-Probe 'service-stopped.stop' (Format-Result (Invoke-Child 'sc.exe' @('stop', 'WSLService') 60))
      $since = Get-Tick
      while ((Get-Service WSLService).Status -ne 'Stopped' -and (Get-Ms $since (Get-Tick)) -lt 60000) { Start-Sleep -Milliseconds 100 }
      Write-Probe 'service-stopped.before-the-write' (Get-ServiceLine)
      try {
        $null = Set-Policy 0 'DWord'
        Write-Probe 'service-stopped.start' (Format-Result (Invoke-Child $Wsl @('-d', $Guest, '-e', '/bin/true') 60))
        Write-Probe 'service-stopped.after' "$(Get-ServiceLine); machines: $(@(Get-Machine).Count)"
      } finally { Watch-Return 'service-stopped' $Guest { Remove-Policy $true } }
    }
  }

  # A WSL 1 distribution, with no WSL 2 machine beside it.
  Invoke-Reading 'wsl1' 8 {
    if (-not (Test-Path $Archive)) { throw 'there is no archive to make it from' }
    if ($made) { $null = Invoke-Child $Wsl @('--shutdown') 60 }
    if (-not (New-Distribution $Guest1 '1')) { Write-Probe 'wsl1' 'not read: it was not made'; return }
    Write-Probe 'wsl1.distributions' (Format-Result (Invoke-Child $Wsl @('--list', '--verbose') 30))
    Read-Round 'wsl1' $Guest1 { Set-Policy 0 'DWord' } { Remove-Policy $true } $false
  }
} finally {
  # Whatever the readings left. The runner is thrown away all the same.
  try { $null = Remove-Policy $true } catch { Write-Host "the policy was not removed: $($_.Exception.Message)" }
  try {
    $null = Invoke-Child $Wsl @('--shutdown') 30
    foreach ($name in $Guest, $Guest1, 'cg-probe-refused') { $null = Invoke-Child $Wsl @('--unregister', $name) 20 }
    Get-ScheduledTask -TaskName 'cg-probe-*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    Remove-NetFirewallRule -DisplayName 'cg-probe' -ErrorAction SilentlyContinue
  } catch { Write-Host "not all was removed: $($_.Exception.Message)" }
  Write-Probe 'end' (Get-Policy)
}
exit 0
