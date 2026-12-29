# Runs once inside the clean machine, at its first logon: the three gathering scripts, each in a
# PowerShell of its own as a person would run it, and then what says which Windows this was. All of it
# goes to the exchange disk this script is on. At the end, well or badly, the machine turns itself off.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot
$log = Join-Path $root 'log'
$utf8 = New-Object System.Text.UTF8Encoding($false)
New-Item -ItemType Directory -Force $log | Out-Null
function Write-Text([string]$Name, $Lines) { [IO.File]::WriteAllLines((Join-Path $log $Name), [string[]]@($Lines), $utf8) }

try {
  $ran = foreach ($script in 'gather.ps1', 'gather-services.ps1', 'gather-takes.ps1') {
    $began = Get-Date
    $said = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $script) 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    Write-Text ($script -replace 'ps1$', 'log') $said
    '{0}: exit {1}, {2:n0} s' -f $script, $code, ((Get-Date) - $began).TotalSeconds
  }
  Write-Text 'scripts.txt' $ran

  $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $tpm = Get-Tpm -ErrorAction SilentlyContinue
  $secure = try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $false }
  $machine = [ordered]@{
    product         = (Get-CimInstance Win32_OperatingSystem).Caption
    edition         = $v.EditionID
    version         = $v.DisplayVersion
    build           = $v.CurrentBuild
    revision        = $v.UBR
    build_lab       = $v.BuildLabEx
    language        = (Get-UICulture).Name
    culture         = (Get-Culture).Name
    system_language = (Get-WinSystemLocale).Name
    powershell      = $PSVersionTable.PSVersion.ToString()
    gathered_at     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    secure_boot     = $secure
    tpm             = [bool]$tpm.TpmPresent
    network_cards   = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter = TRUE').Count
  }
  Write-Text 'machine.json' (ConvertTo-Json $machine)

  # What is installed besides Windows itself: only what the medium brings.
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
  Write-Text 'programs.txt' (Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName |
      ForEach-Object { '{0} | {1} | {2}' -f $_.DisplayName, $_.DisplayVersion, $_.Publisher } | Sort-Object -Unique)
  Write-Text 'updates.txt' (Get-CimInstance Win32_QuickFixEngineering | ForEach-Object { '{0} {1}' -f $_.HotFixID, $_.Description } | Sort-Object)
  Write-Text 'features.txt' (Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | ForEach-Object { $_.FeatureName } | Sort-Object)

  # Which module each command is of, since the modules depend on the edition.
  $env:PSModulePath = "$PSHOME\Modules"
  Write-Text 'commands-by-module.txt' (Get-Command -CommandType Cmdlet, Function, Workflow | Where-Object ModuleName |
      ForEach-Object { '{0} {1}' -f $_.ModuleName, $_.Name } | Sort-Object -Unique)
  Write-Text 'modules.txt' (Get-Module -ListAvailable | ForEach-Object { '{0} | {1} | {2}' -f $_.Name, $_.Version, $_.CompanyName } | Sort-Object -Unique)
} catch {
  Write-Text 'error.txt' ($_ | Out-String)
} finally {
  Write-Text 'done.txt' ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
  Write-VolumeCache -DriveLetter $root.Substring(0, 1) -ErrorAction SilentlyContinue
  Stop-Computer -Force
}
