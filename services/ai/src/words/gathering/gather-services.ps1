# The names of Windows' own services and service groups (read-only), for ../build.ts. A service
# enters only when svchost.exe runs it and its library is in the list gather.ps1 made from files that
# Microsoft signs for and TrustedInstaller owns. A per-user copy (name_1a2b3) is left out.
$ErrorActionPreference = 'Stop'
$out = Join-Path (Split-Path $PSScriptRoot) 'sources'
$own = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
foreach ($n in [IO.File]::ReadAllLines((Join-Path $out 'windows-files.txt'))) { [void]$own.Add($n) }
$names = New-Object System.Collections.Generic.SortedSet[string]
$groups = New-Object System.Collections.Generic.SortedSet[string]
$root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
foreach ($k in Get-ChildItem $root -ErrorAction SilentlyContinue) {
  $name = $k.PSChildName
  if ($name -match '_[0-9a-f]{4,}$' -or $name -notmatch '^[A-Za-z][A-Za-z0-9_-]+$') { continue }
  $image = [string]$k.GetValue('ImagePath')
  if ($image -notmatch '^(%systemroot%|C:\\WINDOWS)\\system32\\svchost\.exe\s+-k\s+(\S+)') { continue }
  $group = $Matches[2]
  $dll = $null
  try { $dll = [string](Get-ItemProperty -LiteralPath ($k.PSPath + '\Parameters') -ErrorAction Stop).ServiceDll } catch { }
  if (-not $dll) { $dll = [string]$k.GetValue('ServiceDll') }
  if (-not $dll -or -not $own.Contains([IO.Path]::GetFileName($dll))) { continue }
  [void]$names.Add($name)
  if ($group -match '^[A-Za-z]+$') { [void]$groups.Add($group) }
}
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllLines((Join-Path $out 'windows-services.txt'), [string[]]@($names), $utf8)
[IO.File]::WriteAllLines((Join-Path $out 'windows-service-groups.txt'), [string[]]@($groups), $utf8)
'services: {0}, groups: {1}' -f $names.Count, $groups.Count
