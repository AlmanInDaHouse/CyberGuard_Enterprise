# Which parameters each command of PowerShell's own modules takes, and what each alias stands for
# (read-only). It asks only for the names gather.ps1 accepted. Writes powershell-takes.txt, one command a
# line with its parameters, and powershell-alias-of.txt. Windows PowerShell 5.1, -NoProfile.
$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path (Split-Path $PSScriptRoot) 'sources'
$env:PSModulePath = "$PSHOME\Modules"
$utf8 = New-Object System.Text.UTF8Encoding($false)
foreach ($m in [IO.File]::ReadAllLines((Join-Path $out 'powershell-modules.txt'))) {
  if ($m -eq 'ISE' -or $m -eq 'Get-NetView') { continue }
  Import-Module $m -DisableNameChecking -WarningAction SilentlyContinue
}
$lines = foreach ($n in [IO.File]::ReadAllLines((Join-Path $out 'powershell-commands.txt'))) {
  $c = Get-Command -Name $n -CommandType Cmdlet, Function | Select-Object -First 1
  if (-not $c) { continue }
  # A parameter's other names too: `-Args` for `-ArgumentList`.
  $p = @(@($c.Parameters.Keys) + @($c.Parameters.Values | ForEach-Object { $_.Aliases }) | Where-Object { $_ -match '^[A-Za-z][A-Za-z0-9]*$' } | Sort-Object -Unique)
  if ($p.Count -gt 0) { '{0} {1}' -f $n, ($p -join ' ') }
}
[IO.File]::WriteAllLines((Join-Path $out 'powershell-takes.txt'), [string[]]@($lines), $utf8)
$alias = foreach ($n in [IO.File]::ReadAllLines((Join-Path $out 'powershell-aliases.txt'))) {
  if ($n -notmatch '^[A-Za-z]+$') { continue }
  $a = Get-Alias -Name $n | Select-Object -First 1
  if ($a -and $a.Definition -match '^[A-Za-z]+-[A-Za-z0-9]+$') { '{0} {1}' -f $n, $a.Definition }
}
[IO.File]::WriteAllLines((Join-Path $out 'powershell-alias-of.txt'), [string[]]@($alias), $utf8)
'commands with parameters: {0}, aliases: {1}' -f @($lines).Count, @($alias).Count
