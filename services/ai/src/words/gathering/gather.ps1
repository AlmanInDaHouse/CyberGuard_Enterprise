# Reads (and changes nothing) the names Windows itself ships on this computer, for ../build.ts.
# A file enters only when its own version record says Microsoft and TrustedInstaller owns it: that is
# what keeps a vendor's driver, a program somebody installed and a user's file out. Names alone are
# written, never a path or an owner. Windows PowerShell 5.1, -NoProfile.
$ErrorActionPreference = 'Stop'
$out = Join-Path (Split-Path $PSScriptRoot) 'sources'
New-Item -ItemType Directory -Force $out | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Write-Lines([string]$Name, $Lines) {
  $sorted = [string[]]@($Lines | Where-Object { $_ } | Sort-Object -Unique)
  [IO.File]::WriteAllLines((Join-Path $out $Name), $sorted, $utf8)
  '{0}: {1}' -f $Name, $sorted.Count
}

$ti = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function Test-Windows($File) {
  try {
    $owner = [IO.File]::GetAccessControl($File.FullName, 'Owner').GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne $ti) { return $false }
    return ([Diagnostics.FileVersionInfo]::GetVersionInfo($File.FullName).CompanyName -like 'Microsoft*')
  } catch { return $false }
}

$dirs = @("$env:WINDIR", "$env:WINDIR\System32", "$env:WINDIR\System32\wbem", "$env:WINDIR\System32\drivers",
  "$env:WINDIR\System32\WindowsPowerShell\v1.0", "$env:WINDIR\System32\OpenSSH",
  "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319")
$files = foreach ($d in $dirs) {
  if (Test-Path $d) {
    Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Extension -match '^\.(exe|dll|cpl|com|ocx|sys|scr|tsp|drv|ax|acm)$' } |
      Where-Object { Test-Windows $_ } | ForEach-Object { $_.Name }
  }
}
Write-Lines 'windows-files.txt' $files

# Consoles and scripts carry no version record: the owner alone decides.
$plain = foreach ($d in $dirs) {
  if (Test-Path $d) {
    Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Extension -match '^\.(msc|vbs|cmd|bat|js)$' } |
      Where-Object {
        try { [IO.File]::GetAccessControl($_.FullName, 'Owner').GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $ti } catch { $false }
      } | ForEach-Object { $_.Name }
  }
}
Write-Lines 'windows-plain.txt' $plain

$folders = foreach ($d in @("$env:WINDIR", "$env:WINDIR\System32")) {
  Get-ChildItem -LiteralPath $d -Directory -Force -ErrorAction SilentlyContinue | Where-Object {
    try { [IO.Directory]::GetAccessControl($_.FullName, 'Owner').GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $ti } catch { $false }
  } | ForEach-Object { $_.Name }
}
Write-Lines 'windows-folders.txt' $folders

# PowerShell's own modules: those under $PSHOME\Modules whose commands say Microsoft.
$env:PSModulePath = "$PSHOME\Modules"
# A workflow too: what PowerShell lists as a function it lists as a workflow once its module was imported.
$cmds = Get-Command -CommandType Cmdlet, Function, Workflow -ErrorAction SilentlyContinue |
  Where-Object { $_.ModuleName -and $_.Name -match '^[A-Za-z]+-[A-Za-z0-9]+$' }
$core = Get-Command -Module Microsoft.PowerShell.*, CimCmdlets -CommandType Cmdlet, Function
$home2 = @{}
# In the order of their characters, whatever the computer's language: the committed file is in it.
$names = New-Object System.Collections.Generic.SortedSet[string]([StringComparer]::OrdinalIgnoreCase)
foreach ($c in @($core) + @($cmds)) {
  $m = $c.Module
  if (-not $home2.ContainsKey($c.ModuleName)) {
    $ok = $false
    try {
      $mi = Get-Module -ListAvailable $c.ModuleName | Select-Object -First 1
      $ok = (-not $mi) -or (($mi.ModuleBase -like "$PSHOME*") -and ($mi.CompanyName -like 'Microsoft*' -or $mi.Author -like 'Microsoft*'))
    } catch { }
    $home2[$c.ModuleName] = $ok
  }
  if (-not $home2[$c.ModuleName]) { continue }
  [void]$names.Add($c.Name)
}
[IO.File]::WriteAllLines((Join-Path $out 'powershell-commands.txt'), [string[]]@($names), $utf8)
'powershell-commands.txt: {0}' -f $names.Count
Write-Lines 'powershell-aliases.txt' (Get-Alias | Where-Object { -not $_.ModuleName -or $_.ModuleName -like 'Microsoft.PowerShell*' } | ForEach-Object { $_.Name })
Write-Lines 'powershell-modules.txt' ($home2.Keys | Where-Object { $home2[$_] })
'build: ' + [Environment]::OSVersion.Version.Build
