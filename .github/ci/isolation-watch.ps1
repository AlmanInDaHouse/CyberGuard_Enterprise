# Watches the network of the disposable runner that rust-ci's isolation tests
# isolate (debt #216). Twice that runner went away for good in the middle of a
# step, and GitHub kept no log of the job: nobody could tell an isolation that
# does not end from a machine that died.
#
# It asks for GitHub every few seconds. No test isolates the host for longer
# than 60 seconds, and another process of the test's own ends that. When the
# network has been gone for longer than -Bound, it writes to -Log what the host
# looks like, removes what an isolation left, by the product's own verb, and,
# if that was not it, starts the network adapter again. So the runner comes
# back with its log, and the log says which of the two gave it back. If neither
# does, or the machine died, the job is lost as before.
#
# -Start runs it as a scheduled task of SYSTEM's: what a step starts itself
# ends with the step (probe pull request #292). It starts on a hosted runner
# alone, and acts once.
#
# -Report is the job's last step. A loss may be under way: the runner gives a
# job up after some 90 seconds with no network, and what it sends then is lost.
# So it waits for the watch to end. It gives what the watch wrote as an
# annotation too, which GitHub keeps when the job's log does not arrive. It
# fails when there was a loss, though every test passed, and when the watch saw
# none of the tests' own isolations: it was not there.
param(
  [Parameter(Mandatory)][string]$Log,
  [string]$Agent,
  [int]$Bound = 150,
  [switch]$Start,
  [switch]$Report
)

if ($Start) {
  $ErrorActionPreference = "Stop"
  if ($env:RUNNER_ENVIRONMENT -ne "github-hosted") { throw "this is no hosted runner" }
  $agentPath = (Resolve-Path $Agent).Path
  $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Log `"$Log`" -Agent `"$agentPath`" -Bound $Bound"
  $action = New-ScheduledTaskAction -Execute (Get-Command pwsh.exe).Source -Argument $arguments
  $null = Register-ScheduledTask -TaskName "cg-isolation-watch" -Action $action -User "SYSTEM" -RunLevel Highest -Force
  Start-ScheduledTask -TaskName "cg-isolation-watch"
  foreach ($second in 1..60) { if (Test-Path $Log) { break }; Start-Sleep -Seconds 1 }
  if (-not (Test-Path $Log)) {
    Get-ScheduledTaskInfo -TaskName "cg-isolation-watch" | Out-String
    throw "the watch did not start"
  }
  Get-Content $Log
  return
}

$ErrorActionPreference = "Continue"

if ($Report) {
  if (-not (Test-Path $Log)) { "no watch was started"; return }
  foreach ($try in 1..80) {
    $text = Get-Content $Log -Raw
    if ($text -match "(?m)^\S+ (BACK|GONE):") { break }
    curl.exe -sS --connect-timeout 5 -m 8 -o NUL https://github.com 2>$null
    if ($LASTEXITCODE -eq 0 -and $text -notmatch "LOST:") { break }
    Start-Sleep -Seconds 3
  }
  $text
  if ($text -match "LOST:") {
    $line = $text.Replace("%", "%25").Replace("`r", "").Replace("`n", "%0A")
    "::error title=The runner was without its network for longer than any test isolates it::$line"
    exit 1
  }
  if ($text -notmatch "back: no network") { throw "the watch saw no isolation" }
  exit 0
}

function Write-Line([string]$text) {
  "$([DateTime]::UtcNow.ToString('HH:mm:ss')) $text" | Out-File -FilePath $Log -Append -Encoding utf8
}

function Write-Block([string]$title, [scriptblock]$read) {
  Write-Line "--- $title"
  try { & $read 2>&1 | Out-String -Width 200 | Out-File -FilePath $Log -Append -Encoding utf8 }
  catch { Write-Line "not read: $_" }
}

function Test-Network {
  curl.exe -sS --connect-timeout 5 -m 8 -o NUL https://github.com 2>$null
  return $LASTEXITCODE -eq 0
}

function Wait-Network([int]$seconds) {
  $until = [DateTime]::UtcNow.AddSeconds($seconds)
  while ([DateTime]::UtcNow -lt $until) {
    if (Test-Network) { return $true }
    Start-Sleep -Seconds 3
  }
  return $false
}

$route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1
$adapter = (Get-NetAdapter -InterfaceIndex $route.ifIndex).Name
Write-Line "watching: process $PID, adapter '$adapter', a loss is $Bound s"

# Each loss is written, the tests' own too: a log with none says that the watch
# was not there.
$seen = [DateTime]::UtcNow
$gone = $false
while ($true) {
  Start-Sleep -Seconds 3
  if (Test-Network) {
    if ($gone) { Write-Line "back: no network for up to $([int]([DateTime]::UtcNow - $seen).TotalSeconds) s" }
    $seen = [DateTime]::UtcNow
    $gone = $false
    continue
  }
  $gone = $true
  if (([DateTime]::UtcNow - $seen).TotalSeconds -ge $Bound) { break }
}

Write-Line "LOST: no network since $($seen.ToString('HH:mm:ss'))"
Write-Block "adapters" { Get-NetAdapter -IncludeHidden | Where-Object Status -ne "Not Present" | Format-Table Name, InterfaceDescription, Status, MacAddress }
Write-Block "addresses" { Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState }
Write-Block "routes" { Get-NetRoute -AddressFamily IPv4 | Where-Object NextHop -ne "0.0.0.0" | Format-Table DestinationPrefix, NextHop, InterfaceAlias }
Write-Block "the product's filters, by Windows' own reading" {
  $state = "$Log.wfp.xml"
  netsh.exe wfp show state "file=$state" | Out-Null
  $text = [IO.File]::ReadAllText($state).ToLowerInvariant()
  # PROVIDER and SUBLAYER of agent/cg-agent/src/response/filters.rs.
  foreach ($key in "0fce98a8-e1c4-4bb0-825d-b6062b95d907", "f69bc73d-cf2d-4c63-ad21-20260cecee20") { "${key}: $($text.Contains($key))" }
}
Write-Block "WSL's policy, and the product's record of it" {
  "AllowWSL: $((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\WSL' -ErrorAction SilentlyContinue).AllowWSL)"
  "record: $(Test-Path 'HKLM:\SOFTWARE\CyberGuard\Agent\Isolation')"
}
Write-Block "processes" { Get-Process cargo, cg-agent, response_*, wsl*, vmmem*, vmcompute, vmwp -ErrorAction SilentlyContinue | Format-Table Name, Id, StartTime, CPU }
Write-Block "Windows' own log" {
  Get-WinEvent -FilterHashtable @{ LogName = "System"; StartTime = $seen.ToLocalTime().AddMinutes(-2) } -MaxEvents 60 |
    ForEach-Object { "$($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss')) $($_.ProviderName) $($_.Id) $(("$($_.Message)" -split "`n")[0])" }
}

Write-Block "the local release" { & $Agent --release-isolation; "exit $LASTEXITCODE" }
if (Wait-Network 30) { Write-Line "BACK: the local release gave the network back"; return }
Write-Block "the adapter, started again" {
  Enable-NetAdapter -Name $adapter -Confirm:$false
  Restart-NetAdapter -Name $adapter -Confirm:$false
}
if (Wait-Network 90) { Write-Line "BACK: the adapter, started again, gave the network back"; return }
Write-Line "GONE: neither gave the network back"
