# Helpers of the step-7 lab scripts in harness/lab/policy: E2's audit policy, E7, E10, E11 and
# E13 of docs/product/validation-plan.md (:514-517, :625-635, :667-692, :713-722), whose README.md
# lists them. Each script dot-sources this file, then calls Assert-LabHost, the lab guard of P1.5
# and P1.6 (:843-869), before anything else. Loading this file defines functions and constants
# and acts on nothing.
#
# The evidence (validation-plan.md:450-476, P1.6): each run writes one folder under the machine's
# evidence root, the parameter file's evidenceRoot, in the kit's Windows layout, the one
# ../endpoint/common.ps1 writes (../README.md, *The evidence*):
# <evidenceRoot>\<experiment>\<UTC stamp>-<phase>\. The root is a local path with a cg-lab, cglab
# or cg-evidence folder (Assert-LabEvidenceRoot). An existing root is used only when no account
# but SYSTEM, Administrators and TrustedInstaller can change it; an absent one is made as
# ../endpoint/common.ps1's New-LabEvidenceRoot makes it, owned by Administrators (by SYSTEM when
# SYSTEM runs) with a protected DACL for SYSTEM and Administrators, and read again once made
# (Initialize-LabEvidenceRoot). The run's folders inherit that DACL. The folder holds:
# - parameters.json and lab-host.json, the parameter file and the mark the run read;
# - NN-<step>.log, each step's output, in UTF-8 (not through Tee-Object, whose UTF-16 the plan's
#   note of 2026-12-16 leaves to the development host's own runs);
# - steps.jsonl, one JSON line per step: its name and description, its start and end in UTC,
#   $LASTEXITCODE after it, and the error it threw, if any;
# - run.log, the script's own lines, each stamped in UTC;
# - burn\, the setup's logs, each copied only when it does not hold the bootstrap file's token
#   (Invoke-LabSetup; Burn writes them outside the evidence first);
# - summary.json, the readings the experiment asks for, the setup logs copied and withheld, and
#   the commands that follow the run.
# With -DryRun a script prints each step, its description and its commands, and runs, reads and
# writes nothing.
#
# Why this file does not dot-source ../endpoint/common.ps1, as e3-dc-gpo.ps1 does: e13-wdac.ps1
# runs these helpers in ConstrainedLanguage mode, where common.ps1's load (New-Object of
# System.Text.UTF8Encoding) fails and its file and token helpers ([System.IO.File],
# NetworkCredential, FileStream) cannot run; its Set-StrictMode would reach every script here; and
# five of its functions share a name with this file's and differ from them in their parameters or
# their output (Assert-LabHost, Get-LabParam, Get-LabWriterRefusal, Format-LabUtc, Get-LabEvents).
# The few rules both apply (the evidence root, the setup's logs read for the token) are therefore
# written here in the forms that ConstrainedLanguage mode admits, each naming the common.ps1
# function it follows.
#
# Language mode: the functions marked [CLM] use cmdlets, core types and property reads alone, so
# that they also run in ConstrainedLanguage mode, which an enforced App Control policy imposes on
# an unsigned script (e13-wdac.ps1 after its policy is enforced). The others need FullLanguage.
#
# No function parses a command's localized output: the readings are exit codes, CIM objects,
# events by id read with Get-WinEvent -FilterHashtable, SIDs, and the product's own ASCII lines.

$CgLabService = 'CyberGuardAgent'
$CgLabCustodyPrintsDirectory = 'Directory O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$CgLabCustodyPrintsExecutable = 'O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA) True'

# [CLM] An object of named values. ConstrainedLanguage refuses the [pscustomobject] cast, and
# admits New-Object PSObject.
function New-LabObject {
  param([hashtable]$Property)
  New-Object -TypeName PSObject -Property $Property
}

# [CLM] The agent's data directory and executable, as install.md:795-800 gives them.
function Get-LabAgentDir { Join-Path $env:ProgramData 'CyberGuard\agent' }
function Get-LabAgentExe { Join-Path $env:ProgramFiles 'CyberGuard\Agent\cg-agent.exe' }

# [CLM] The current time in UTC, and a time written as ISO 8601 in UTC (round-trip format).
function Get-LabUtcNow { [datetime]::UtcNow }
function Format-LabUtc {
  param([datetime]$Time)
  $Time.ToUniversalTime().ToString('o')
}

# [CLM] Milliseconds since the Unix epoch, as lab-server-reading.sh and lab-export.sh take them.
function ConvertTo-LabUnixMs {
  param([datetime]$Time)
  $ticks = $Time.ToUniversalTime().Ticks - 621355968000000000
  $rest = $ticks % 10000
  [long](($ticks - $rest) / 10000)
}

# [CLM] The exit code 2 and one line, "<script>: refused: <reason>", before the script's first
# action: a refusal of the lab guard (validation-plan.md:855-857), a value the parameter file
# lacks or holds malformed (:847-848), or a usage error. 0 is done and 1 failed (the kit's exit
# codes, ../README.md). The line goes to standard output through Write-Host: ConstrainedLanguage
# mode, which e13-wdac.ps1 runs under once its policy is enforced, admits no call on
# [Console]::Error, which ../endpoint/ writes it to. The script's name is the one that
# dot-sourced this file.
$CgLabScriptName = Split-Path -Leaf $MyInvocation.PSCommandPath
function Stop-LabUsage {
  param([string]$Message)
  Write-Host ('{0}: refused: usage: {1}' -f $CgLabScriptName, $Message)
  exit 2
}
function Stop-LabRefusal {
  param([string]$Message)
  Write-Host ('{0}: refused: {1}' -f $CgLabScriptName, $Message)
  exit 2
}

# The lab mark (validation-plan.md:851-854), which Manuel creates on each Windows machine of the
# lab and no script creates or changes, and the Windows roles of the plan it may name (:222-234);
# H3's mark, /etc/cg-lab/lab-host.json, is lab-server-reading.sh's (through ../h3/lab-lib.sh).
# The same mark, with the same keys (role, computerName, the name compared without case), serves
# harness/lab/endpoint and harness/lab/detection-sim, whose guards read it alike.
$CgLabMarkPath = 'C:\cg-lab\lab-host.json'
$CgLabRoles = @('DC', 'V-2019', 'V-10', 'V-11', 'PE')
# SYSTEM, Administrators and TrustedInstaller: the accounts that may own and change the mark and
# its folder, by their SDDL aliases or SIDs.
$CgLabTrustedSddl = @('SY', 'BA', 'S-1-5-18', 'S-1-5-32-544',
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# The rights an SDDL access entry names by two letters, and those that change an object:
# FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
# DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL and GENERIC_WRITE (0x500D0156).
$CgLabSddlRights = @{
  GA = 268435456; GX = 536870912; GW = 1073741824; GR = 2147483648
  SD = 65536; RC = 131072; WD = 262144; WO = 524288
  FA = 2032127; FR = 1179785; FW = 1179926; FX = 1179808
  CC = 1; DC = 2; LC = 4; SW = 8; RP = 16; WP = 32; DT = 64; LO = 128; CR = 256
}
$CgLabWriteMask = [int64]1343029590

# [CLM] Why an account other than SYSTEM, Administrators or TrustedInstaller could change a file
# or folder (its owner, or an allow entry, not inherit-only, with a right that changes it), or a
# reparse point; $null when none could. Read from Get-Acl's SDDL, which also runs in
# ConstrainedLanguage mode; an entry it cannot read counts as one that could.
function Get-LabWriterRefusal {
  param([string]$Path)
  try {
    $item = Get-Item -Force -LiteralPath $Path -ErrorAction Stop
    if ("$($item.Attributes)" -match 'ReparsePoint') { return "$Path is a reparse point" }
    $sddl = "$((Get-Acl -LiteralPath $Path -ErrorAction Stop).Sddl)"
  } catch {
    return "$Path cannot be read"
  }
  if ($sddl -notmatch '^O:(S-1-[0-9-]+|[A-Z]{2})') { return "$Path has no owner that can be read" }
  if ($CgLabTrustedSddl -notcontains $Matches[1]) { return "$Path is owned by $($Matches[1]), not by SYSTEM or Administrators" }
  if ($sddl -match 'D:NO_ACCESS_CONTROL' -or $sddl -notmatch 'D:[A-Z]*((?:\([^()]*\))*)(.?)') {
    return "$Path has no DACL that limits who changes it"
  }
  $entries = $Matches[1]
  # An entry with parentheses inside, a conditional one, is not read: it counts as a writer.
  if ($Matches[2] -eq '(') { return "$Path has an entry this check cannot read" }
  if ([string]::IsNullOrEmpty($entries)) { return $null }
  foreach ($ace in ($entries.Trim('(', ')') -split '\)\(')) {
    $fields = $ace -split ';'
    if ($fields.Count -lt 6) { return "$Path has an entry this check cannot read: ($ace)" }
    if ($fields[0] -ne 'A' -and $fields[0] -ne 'XA') { continue }
    if ($fields[1] -match 'IO') { continue }
    if ($CgLabTrustedSddl -contains $fields[5]) { continue }
    $mask = [int64]0
    if ($fields[2] -match '^0[xX][0-9A-Fa-f]+$') {
      $mask = [int64]$fields[2]
    } else {
      $rights = $fields[2]
      if (($rights.Length % 2) -ne 0) { return "$Path has an entry this check cannot read: ($ace)" }
      for ($i = 0; $i -lt $rights.Length; $i += 2) {
        $token = $rights.Substring($i, 2)
        if (-not $CgLabSddlRights.ContainsKey($token)) { return "$Path has an entry this check cannot read: ($ace)" }
        $mask = $mask -bor [int64]$CgLabSddlRights[$token]
      }
    }
    if (($mask -band $CgLabWriteMask) -ne 0) { return "$Path gives $($fields[5]) a right to change it" }
  }
  $null
}

# [CLM] A JSON file's object, or a refusal naming the file.
function Read-LabJsonObject {
  param([string]$Path, [string]$What)
  $text = $null
  try {
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
  } catch {
    Stop-LabRefusal ('{0} {1} cannot be read' -f $What, $Path)
  }
  $object = $null
  try { $object = $text | ConvertFrom-Json -ErrorAction Stop } catch { $object = $null }
  if ($null -eq $object -or
    -not ($object.PSObject.TypeNames -contains 'System.Management.Automation.PSCustomObject')) {
    Stop-LabRefusal ('{0} {1} is not a JSON object' -f $What, $Path)
  }
  $object
}

# [CLM] A JSON object's value under a key, when it is a non-empty string; $null otherwise.
function Get-LabJsonString {
  param($Object, [string]$Name)
  $property = $Object.PSObject.Properties[$Name]
  if ($null -eq $property) { return $null }
  $value = $property.Value
  if ($value -is [string] -and $value.Length -gt 0) { return $value }
  $null
}

# [CLM] The roles a mark names under `role`: one, or a list of them. None when it names
# anything but the plan's Windows roles.
function Get-LabMarkRoles {
  param($Mark)
  $property = $Mark.PSObject.Properties['role']
  if ($null -eq $property -or $null -eq $property.Value) { return }
  $roles = @()
  foreach ($role in @($property.Value)) {
    if (-not ($role -is [string]) -or -not ($CgLabRoles -ccontains $role)) { return }
    $roles += $role
  }
  $roles
}

# [CLM] The lab guard (validation-plan.md:843-869, P1.5 and P1.6), the script's first call. It
# reads the mark and the parameter file and changes nothing. It refuses (2, one line) when the
# mark is absent, malformed, or changeable by an account other than SYSTEM, Administrators or
# TrustedInstaller (the mark or its folder, as harness/lab/endpoint's guard refuses it), when it
# names none of the script's roles, or another computer than this one, when the parameter file
# is absent or names another role or computer than the mark; with -Disposable, a script that
# breaks a machine's state, also when the mark names PE or DC (:858-859). The development host
# has no mark, so every script refuses there (:860). It returns the role, the computer's name
# and the parameter file, whose values Get-LabParam reads.
function Assert-LabHost {
  param([string[]]$Roles, [string]$ParameterFile, [switch]$Disposable)
  if (-not (Test-Path -LiteralPath $CgLabMarkPath -PathType Leaf)) {
    Stop-LabRefusal ('the lab mark {0} is absent: this is not a marked lab host' -f $CgLabMarkPath)
  }
  foreach ($guarded in @((Split-Path -Parent $CgLabMarkPath), $CgLabMarkPath)) {
    $why = Get-LabWriterRefusal $guarded
    if ($null -ne $why) { Stop-LabRefusal "the lab mark is not SYSTEM's and Administrators' alone: $why" }
  }
  $mark = Read-LabJsonObject $CgLabMarkPath 'the lab mark'
  $markRoles = @(Get-LabMarkRoles $mark)
  $markComputer = Get-LabJsonString $mark 'computerName'
  if ($markRoles.Count -eq 0 -or $null -eq $markComputer) {
    Stop-LabRefusal ('the lab mark {0} does not name a role of the plan ({1}) and a computerName' -f
      $CgLabMarkPath, ($CgLabRoles -join ', '))
  }
  if ($Disposable -and ($markRoles -ccontains 'PE' -or $markRoles -ccontains 'DC')) {
    Stop-LabRefusal (('the lab mark names {0}: this script breaks a machine''s state and runs on ' +
        'a disposable virtual machine alone, never on PE or DC') -f ($markRoles -join ' and '))
  }
  $role = $null
  foreach ($markRole in $markRoles) { if ($Roles -ccontains $markRole) { $role = $markRole } }
  if ($null -eq $role) {
    Stop-LabRefusal ('the lab mark names the role {0}; this script runs on {1}' -f
      ($markRoles -join ' and '), ($Roles -join ', '))
  }
  if ($markComputer -ne $env:COMPUTERNAME) {
    Stop-LabRefusal ('the lab mark names the computer {0}; this machine is {1}' -f $markComputer,
      $env:COMPUTERNAME)
  }
  if ([string]::IsNullOrEmpty($ParameterFile)) {
    Stop-LabRefusal 'no -ParameterFile: give this machine''s parameter file'
  }
  if (-not (Test-Path -LiteralPath $ParameterFile -PathType Leaf)) {
    Stop-LabRefusal ('the parameter file {0} is absent' -f $ParameterFile)
  }
  $paramsPath = (Resolve-Path -LiteralPath $ParameterFile).ProviderPath
  $params = Read-LabJsonObject $paramsPath 'the parameter file'
  $paramsRole = Get-LabJsonString $params 'role'
  $paramsComputer = Get-LabJsonString $params 'computerName'
  if ($paramsRole -cne $role -or $paramsComputer -ne $markComputer) {
    Stop-LabRefusal ('the parameter file {0} is another machine''s: it names {1} ({2}), and this machine is {3} ({4})' -f
      $paramsPath, $paramsComputer, $paramsRole, $markComputer, $role)
  }
  New-LabObject @{ Role = $role; ComputerName = $markComputer; ParamsPath = $paramsPath; Params = $params }
}

# [CLM] The parameter file and the mark kept with the run's evidence (validation-plan.md:845-846:
# the file is kept with the evidence), as parameters.json and lab-host.json in its folder.
function Save-LabParameterFile {
  param($Run, $Lab)
  $Run.Summary.parameterFile = $Lab.ParamsPath
  if ($Run.DryRun) { return }
  Copy-Item -LiteralPath $Lab.ParamsPath -Destination (Join-Path $Run.Dir 'parameters.json')
  Copy-Item -LiteralPath $CgLabMarkPath -Destination (Join-Path $Run.Dir 'lab-host.json')
}

# [CLM] A value of the parameter file (validation-plan.md:843-849): a non-empty string, or the
# stop before the script's first action that names the key the file lacks.
function Get-LabParam {
  param($Lab, [string]$Name)
  $value = Get-LabJsonString $Lab.Params $Name
  if ($null -eq $value) {
    Stop-LabRefusal ('the parameter file {0} lacks {1}' -f $Lab.ParamsPath, $Name)
  }
  $value
}

# [CLM] Checks of the values, each named as the parameter file or the command line gives it.
function Assert-LabSha {
  param([string]$Name, [string]$Value)
  if ($Value -cnotmatch '^[0-9a-f]{40}$') {
    Stop-LabUsage "$Name is a full SHA, 40 lowercase hexadecimal digits"
  }
}
# [CLM] The kit's rule for an evidence root (../README.md, *The evidence*; P1.6: no root outside
# the lab's folders), as ../endpoint/common.ps1's 'evidence' kind and
# ../detection-sim/simulate.ps1 check it: a local path of letters, digits, '.', '_' and '-', with
# no '.' or '..' folder, one of whose folders begins with cg-lab, cglab or cg-evidence, so that no
# value puts the evidence in a system folder.
function Assert-LabEvidenceRoot {
  param($Lab, [string]$Value)
  $wrapped = '\' + $Value.TrimEnd('\') + '\'
  if ($Value -notmatch '^[A-Za-z]:(\\[A-Za-z0-9._-]+)+\\?$' -or $wrapped -match '\\\.\.?\\' -or
    $wrapped -notmatch '\\(cg-lab|cglab|cg-evidence)[A-Za-z0-9._-]*\\') {
    Stop-LabRefusal (('the parameter file {0}''s evidenceRoot ''{1}'' is not a local path, without ' +
        'spaces, with a cg-lab, cglab or cg-evidence folder, such as C:\cg-evidence') -f $Lab.ParamsPath, $Value)
  }
}
function Assert-LabFile {
  param([string]$Name, [string]$Value, [bool]$DryRun)
  if ([string]::IsNullOrEmpty($Value)) { Stop-LabUsage "$Name is required" }
  if ($Value -match ' ') { Stop-LabUsage "$Name is a path without spaces" }
  if (-not $DryRun -and -not (Test-Path -LiteralPath $Value -PathType Leaf)) {
    Stop-LabUsage "$Name names no file: $Value"
  }
}
function Assert-LabSha256 {
  param([string]$Name, [string]$Value)
  if ($Value -notmatch '^[0-9A-Fa-f]{64}$') { Stop-LabUsage "$Name is a SHA-256, 64 hexadecimal digits" }
}

# [CLM] The values every Windows script of this folder reads first: the build, the evidence
# root and, where the script names it, the setup (validation-plan.md:454-455). The keys are the
# ones harness/lab/endpoint reads too (lab-params.example.json): one parameter file per machine.
# The setup is checked against setupSha256 before any action: a script runs the build under
# test's setup alone.
function Get-LabRunParams {
  param($Lab, [bool]$DryRun, [switch]$Setup)
  $commit = Get-LabParam $Lab 'commit'
  $tree = Get-LabParam $Lab 'tree'
  $root = Get-LabParam $Lab 'evidenceRoot'
  Assert-LabSha 'commit' $commit
  Assert-LabSha 'tree' $tree
  Assert-LabEvidenceRoot $Lab $root
  $setupPath = $null
  if ($Setup) {
    $setupPath = Get-LabParam $Lab 'setupSource'
    $setupSha256 = Get-LabParam $Lab 'setupSha256'
    Assert-LabFile 'setupSource' $setupPath $DryRun
    Assert-LabSha256 'setupSha256' $setupSha256
    if (-not $DryRun) {
      $matched = Test-LabFileSha256 -Path $setupPath -Sha256 $setupSha256
      if ($null -eq $matched) { Stop-LabRefusal "the SHA-256 of setupSource $setupPath cannot be read here" }
      if (-not $matched) { Stop-LabRefusal "the SHA-256 of setupSource $setupPath is not setupSha256" }
    }
  }
  New-LabObject @{ Commit = $commit; Tree = $tree; EvidenceRoot = $root; SetupPath = $setupPath }
}

# [CLM] The integrity level of this process, read from its token's mandatory label SID.
function Get-LabIntegrityLevel {
  $groups = @(& whoami.exe /groups /fo csv /nh 2> $null)
  if ($groups -match 'S-1-16-16384') { return 'system' }
  if ($groups -match 'S-1-16-12288') { return 'high' }
  if ($groups -match 'S-1-16-8192') { return 'medium' }
  if ($groups -match 'S-1-16-4096') { return 'low' }
  'unknown'
}

# [CLM] The experiments run elevated (validation-plan.md:1062); a dry run need not be. Called
# before New-LabRun, so that a refusal leaves no folder behind.
function Assert-LabElevated {
  param([bool]$DryRun)
  if ($DryRun) { return }
  $level = Get-LabIntegrityLevel
  if ($level -ne 'high' -and $level -ne 'system') {
    Stop-LabRefusal "this PowerShell runs at $level integrity: open it with Run as administrator"
  }
}

# The SDDL of an evidence root made here: ../endpoint/common.ps1's $CgDirectorySddl, the runbook's
# protected directory (install.md :367-373), owned by Administrators, or by SYSTEM when SYSTEM
# makes it.
$CgLabEvidenceRootSddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$CgLabEvidenceRootSddlSystem = 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

# The evidence root (P1.6), before the run's folder is made, as ../endpoint/common.ps1's Enter-Lab
# and New-LabEvidenceRoot treat it: an existing one is used only when no account but SYSTEM,
# Administrators and TrustedInstaller can change it (Get-LabWriterRefusal); an absent one is made
# with a protected DACL for SYSTEM and Administrators, then read again, since CreateDirectory
# returns a folder another account placed at that name first without applying the DACL. Each
# refusal exits 2 before the run's first step. [CLM] for an existing root; making one needs
# FullLanguage, so in ConstrainedLanguage mode (e13-wdac.ps1 once its policy is enforced) an
# absent root refuses: the phases before the enforcement have made it.
function Initialize-LabEvidenceRoot {
  param([string]$Path)
  if (Test-Path -LiteralPath $Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { Stop-LabRefusal "the evidence root $Path is not a folder" }
    $why = Get-LabWriterRefusal $Path
    if ($null -ne $why) { Stop-LabRefusal "the evidence root is not SYSTEM's and Administrators' alone: $why" }
    return
  }
  $mode = "$($ExecutionContext.SessionState.LanguageMode)"
  if ($mode -ne 'FullLanguage') {
    Stop-LabRefusal ("the evidence root $Path is absent, and $mode mode cannot make it with its " +
      'protected DACL: a phase run before the policy''s enforcement makes it')
  }
  $sddl = $CgLabEvidenceRootSddl
  if ((Get-LabIntegrityLevel) -eq 'system') { $sddl = $CgLabEvidenceRootSddlSystem }
  $security = New-Object System.Security.AccessControl.DirectorySecurity
  $security.SetSecurityDescriptorSddlForm($sddl)
  $null = [System.IO.Directory]::CreateDirectory($Path, $security)
  $why = Get-LabWriterRefusal $Path
  if ($null -ne $why) { Stop-LabRefusal "the evidence root is not SYSTEM's and Administrators' alone: $why" }
}

# [CLM] A new run: its folder, <evidenceRoot>\<experiment>\<UTC stamp>-<phase>\ (the kit's Windows
# layout, ../endpoint/common.ps1's), its step counter and its summary. The evidence root is checked,
# or made, first (Initialize-LabEvidenceRoot); the run's folders inherit its DACL.
function New-LabRun {
  param([string]$Experiment, [string]$Machine, [string]$Phase, [string]$EvidenceRoot,
    [bool]$DryRun)
  $stamp = (Get-LabUtcNow).ToString("yyyyMMdd'T'HHmmss'Z'")
  $dir = Join-Path (Join-Path $EvidenceRoot $Experiment) ('{0}-{1}' -f $stamp, $Phase.ToLowerInvariant())
  $run = @{
    Experiment = $Experiment; Machine = $Machine; Phase = $Phase; Dir = $dir; DryRun = $DryRun
    EvidenceRoot = $EvidenceRoot; Index = 0; Started = (Get-LabUtcNow); Summary = @{}
  }
  if ($DryRun) {
    Write-Host ("[dry-run] the run's folder would be $dir, in an evidence root no account but " +
      'SYSTEM, Administrators and TrustedInstaller can change (made with a protected DACL when ' +
      'absent); nothing is run, read or written')
  } else {
    Initialize-LabEvidenceRoot $EvidenceRoot
    if (Test-Path -LiteralPath $dir) { Stop-LabRefusal "$dir exists" }
    $null = New-Item -ItemType Directory -Path $dir -Force
  }
  Write-LabNote $run ('{0} {1} on {2} ({3}), language mode {4}' -f $Experiment, $Phase, $Machine,
    $env:COMPUTERNAME, $ExecutionContext.SessionState.LanguageMode)
  $run.Summary.experiment = $Experiment
  $run.Summary.phase = $Phase
  $run.Summary.machine = $Machine
  $run.Summary.computer = $env:COMPUTERNAME
  $run.Summary.runFolder = $dir
  $run.Summary.startedUtc = Format-LabUtc $run.Started
  $run.Summary.languageMode = "$($ExecutionContext.SessionState.LanguageMode)"
  $run
}

# [CLM] A line of the script's own, printed and kept in run.log.
function Write-LabNote {
  param($Run, [string]$Text)
  $line = '{0} {1}' -f (Format-LabUtc (Get-LabUtcNow)), $Text
  Write-Host $line
  if (-not $Run.DryRun) {
    $line | Out-File -FilePath (Join-Path $Run.Dir 'run.log') -Append -Encoding utf8
  }
}

# [CLM] One step: in a dry run its description and commands are printed and nothing runs;
# otherwise its output goes to the console and, in UTF-8, to NN-<name>.log, and its
# record to steps.jsonl. It returns the step's raw output. Its own variables begin with cg so
# that the step's script block, which resolves variables through the callers' scopes, reads the
# script's own. The output shows when the step ends: a step that asks the operator to act also
# writes its request with Write-Host, which shows at once.
function Invoke-LabStep {
  param($Run, [string]$Name, [string]$Description, [scriptblock]$Script)
  $Run.Index = $Run.Index + 1
  $cgIndex = '{0:D2}' -f $Run.Index
  if ($Run.DryRun) {
    Write-Host ('[dry-run] {0} {1}: {2}' -f $cgIndex, $Name, $Description)
    foreach ($cgLine in ("$Script".Trim() -split "`r?`n")) {
      Write-Host ('            ' + $cgLine.TrimEnd())
    }
    return , @()
  }
  $cgLog = Join-Path $Run.Dir ('{0}-{1}.log' -f $cgIndex, $Name)
  $cgStart = Get-LabUtcNow
  Write-LabNote $Run ('step {0} {1}: {2}' -f $cgIndex, $Name, $Description)
  $global:LASTEXITCODE = 0
  $cgThrew = $null
  $cgRaw = @()
  $cgPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $cgRaw = @(& $Script 2>&1)
  } catch {
    $cgThrew = "$($_.FullyQualifiedErrorId): $_"
  } finally {
    $ErrorActionPreference = $cgPreference
  }
  $cgCode = $global:LASTEXITCODE
  # The output is rendered whole and in order: Format-List's objects must reach Out-String as one
  # sequence. An error record, a native command's standard error among them, becomes one line.
  $cgText = @($cgRaw | ForEach-Object {
      if ($null -ne $_ -and $_.PSObject.TypeNames -contains 'System.Management.Automation.ErrorRecord') {
        "stderr: $_"
      } else {
        $_
      }
    } | Out-String -Stream -Width 4096)
  if ($null -ne $cgThrew) { $cgText += "threw: $cgThrew" }
  if ($cgText.Count -eq 0) { $cgText = @('(no output)') }
  # UTF-8, as the kit's evidence is written (the plan's note of 2026-12-16), not through
  # Tee-Object, which Windows PowerShell 5.1 writes in UTF-16.
  $cgText | Out-File -FilePath $cgLog -Encoding utf8 -Width 4096
  $cgText | Out-Host
  $cgRecord = New-LabObject @{
    index = $Run.Index; name = $Name; description = $Description
    startUtc = (Format-LabUtc $cgStart); endUtc = (Format-LabUtc (Get-LabUtcNow))
    lastExitCode = $cgCode; threw = $cgThrew; log = (Split-Path -Leaf $cgLog)
  }
  $cgRecord | ConvertTo-Json -Compress |
    Out-File -FilePath (Join-Path $Run.Dir 'steps.jsonl') -Append -Encoding utf8
  return , $cgRaw
}

# [CLM] A file of the run: JSON lines, or the summary.
function Add-LabJsonLine {
  param($Run, [string]$File, $Object)
  if ($Run.DryRun) { return }
  $Object | ConvertTo-Json -Compress -Depth 6 |
    Out-File -FilePath (Join-Path $Run.Dir $File) -Append -Encoding utf8
}
function Save-LabSummary {
  param($Run)
  $Run.Summary.endedUtc = Format-LabUtc (Get-LabUtcNow)
  if ($Run.DryRun) {
    Write-Host '[dry-run] summary.json would hold:'
    Write-Host ($Run.Summary | ConvertTo-Json -Depth 6)
    foreach ($line in @($Run.Summary['next'])) { if ($null -ne $line) { Write-Host "[dry-run] next: $line" } }
    return
  }
  $Run.Summary | ConvertTo-Json -Depth 6 |
    Out-File -FilePath (Join-Path $Run.Dir 'summary.json') -Encoding utf8
  Write-LabNote $Run "summary: $(Join-Path $Run.Dir 'summary.json')"
  # ConvertTo-Json writes < and > as escapes: the next commands also go to run.log as typed.
  if ($null -ne $Run.Summary['next']) {
    foreach ($line in @($Run.Summary.next)) { Write-LabNote $Run "next: $line" }
  }
}

# [CLM] The evidence's build and machine (validation-plan.md:454-457): the commit and tree, the
# SHA-256 of the setup and of the installed cg-agent.exe; the edition, build and UBR; Defender's
# product version and real-time protection; the elevation; the clock's source.
function Write-LabMachineRecord {
  param($Run, [string]$Commit, [string]$Tree, [string]$SetupPath)
  $Run.Summary.commit = $Commit
  $Run.Summary.tree = $Tree
  $null = Invoke-LabStep $Run 'build' 'the commit and tree; SHA-256 of the setup and cg-agent.exe' {
    "commit $Commit"
    "tree $Tree"
    if ([string]::IsNullOrEmpty($SetupPath)) {
      'setup: not given'
    } else {
      $h = Get-FileHash -Algorithm SHA256 -LiteralPath $SetupPath
      "setup $($h.Path) sha256 $($h.Hash.ToLowerInvariant())"
    }
    $exe = Get-LabAgentExe
    if (Test-Path -LiteralPath $exe -PathType Leaf) {
      $h = Get-FileHash -Algorithm SHA256 -LiteralPath $exe
      "cg-agent.exe $($h.Path) sha256 $($h.Hash.ToLowerInvariant())"
    } else {
      "cg-agent.exe: not installed ($exe)"
    }
  }
  $null = Invoke-LabStep $Run 'machine' 'edition, build and UBR; Defender; the domain role' {
    Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
      Select-Object ProductName, EditionID, DisplayVersion, ReleaseId, CurrentBuild, UBR,
      InstallationType
    Get-CimInstance -ClassName Win32_OperatingSystem |
      Select-Object Caption, Version, BuildNumber, OSLanguage, LastBootUpTime
    Get-CimInstance -ClassName Win32_ComputerSystem |
      Select-Object Name, Domain, PartOfDomain, DomainRole, NumberOfLogicalProcessors,
      TotalPhysicalMemory
    Get-MpComputerStatus |
      Select-Object AMProductVersion, AMServiceVersion, AntivirusSignatureVersion,
      RealTimeProtectionEnabled, IsTamperProtected
  }
  $null = Invoke-LabStep $Run 'elevation' 'whoami /groups and /user; the mandatory level by its SID' {
    & whoami.exe /groups
    "whoami exit code: $LASTEXITCODE"
    & whoami.exe /user
    "integrity level (by the mandatory label's SID): $(Get-LabIntegrityLevel)"
  }
  $null = Invoke-LabStep $Run 'clock' 'w32tm /query /source, and the UTC time' {
    & w32tm.exe /query /source
    "w32tm exit code: $LASTEXITCODE"
    "utc now: $(Format-LabUtc (Get-LabUtcNow))"
  }
}

# [CLM] The last boot, in UTC.
function Get-LabBootUtc {
  (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
}

# [CLM] The service, as Win32_Service gives it: state, account, command line, process, and the
# Win32 and service-specific exit codes (install.md:859: 1066 and the agent's code).
function Get-LabServiceReading {
  param([string]$Name = 'CyberGuardAgent')
  $s = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
  if ($null -eq $s) {
    return New-LabObject @{
      name = $Name; present = $false; state = $null; startMode = $null; startName = $null
      pathName = $null; processId = $null; processStartUtc = $null; exitCode = $null
      serviceSpecificExitCode = $null
    }
  }
  $started = $null
  if ($s.ProcessId) {
    $p = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($s.ProcessId)"
    if ($null -ne $p) { $started = Format-LabUtc $p.CreationDate }
  }
  New-LabObject @{
    name = $s.Name; present = $true; state = $s.State; startMode = $s.StartMode
    startName = $s.StartName; pathName = $s.PathName; processId = $s.ProcessId
    processStartUtc = $started; exitCode = $s.ExitCode
    serviceSpecificExitCode = $s.ServiceSpecificExitCode
  }
}

# [CLM] Waits until the service is Running or Stopped, unchanged for StableSeconds, and prints
# each change of state or process.
function Wait-LabServiceSettled {
  param([string]$Name = 'CyberGuardAgent', [int]$TimeoutSeconds = 120, [int]$StableSeconds = 15)
  $deadline = (Get-LabUtcNow).AddSeconds($TimeoutSeconds)
  $last = $null
  $since = Get-LabUtcNow
  while ((Get-LabUtcNow) -lt $deadline) {
    $r = Get-LabServiceReading -Name $Name
    $key = '{0}/{1}' -f $r.state, $r.processId
    if ($key -ne $last) {
      $last = $key
      $since = Get-LabUtcNow
      '{0} {1}: state {2}, process {3}, exit codes {4}/{5}' -f (Format-LabUtc $since), $Name,
      $r.state, $r.processId, $r.exitCode, $r.serviceSpecificExitCode
    } elseif (($r.state -eq 'Running' -or $r.state -eq 'Stopped' -or -not $r.present) -and
      ((Get-LabUtcNow) - $since).TotalSeconds -ge $StableSeconds) {
      "settled: $Name $key for $StableSeconds s"
      return
    }
    Start-Sleep -Seconds 2
  }
  "not settled within $TimeoutSeconds s: $Name $last"
}

# [CLM] The agent's log files, oldest first: agent.5.jsonl to agent.1.jsonl, then agent.jsonl
# (install.md:859).
function Get-LabAgentLogFiles {
  $logs = Join-Path (Get-LabAgentDir) 'logs'
  foreach ($n in @('agent.5.jsonl', 'agent.4.jsonl', 'agent.3.jsonl', 'agent.2.jsonl',
      'agent.1.jsonl', 'agent.jsonl')) {
    $p = Join-Path $logs $n
    if (Test-Path -LiteralPath $p -PathType Leaf) { $p }
  }
}

# [CLM] The agent's log lines whose timestamp falls in the window, all of them with -All. Each
# file is read whole and closed at once: a reader that keeps agent.jsonl open stops its
# rotation (install.md:740).
function Get-LabAgentLogLines {
  param([datetime]$FromUtc, [datetime]$ToUtc, [switch]$All)
  $from = $FromUtc.ToUniversalTime()
  $to = $ToUtc.ToUniversalTime()
  foreach ($file in @(Get-LabAgentLogFiles)) {
    $lines = Get-Content -LiteralPath $file -Encoding UTF8 -ReadCount 0 -ErrorAction Stop
    foreach ($line in $lines) {
      if ($All) { $line; continue }
      if ($line -match '"timestamp":"([^"]+)"') {
        try { $t = ([datetime]$Matches[1]).ToUniversalTime() } catch { continue }
        if ($t -ge $from -and $t -le $to) { $line }
      }
    }
  }
}

# [CLM] The agent's identity lines, "agent identity ready" at each start of the service
# (install.md:735), with the id under fields."agent.id"; and its enrollment lines.
function Get-LabAgentIdentityLines {
  param([datetime]$FromUtc, [datetime]$ToUtc, [switch]$All)
  foreach ($line in @(Get-LabAgentLogLines -FromUtc $FromUtc -ToUtc $ToUtc -All:$All)) {
    if ($line -match '"agent identity ready"|"enrollment response received"') {
      try {
        $o = $line | ConvertFrom-Json
        $id = $null
        foreach ($p in $o.fields.PSObject.Properties) {
          if ($p.Name -eq 'agent.id' -or $p.Name -eq 'agent_id') { $id = "$($p.Value)" }
        }
        New-LabObject @{ timeUtc = "$($o.timestamp)"; message = "$($o.fields.message)"; agentId = $id }
      } catch {
        New-LabObject @{ timeUtc = $null; message = 'unparsed line'; agentId = $null }
      }
    }
  }
}

# [CLM] The agent's id: the last "agent identity ready" line of its log, or $null.
function Get-LabAgentId {
  $last = $null
  foreach ($l in @(Get-LabAgentIdentityLines -FromUtc (Get-LabUtcNow) -ToUtc (Get-LabUtcNow) -All)) {
    if ($l.message -eq 'agent identity ready' -and $l.agentId) { $last = $l.agentId }
  }
  $last
}

# [CLM] Events by log and id, in a window, each with its time in UTC, its id, its provider, its
# record id and its insertion strings (Properties), never its localized message. An empty
# result is no match; a query that failed otherwise returns one object whose error is set.
function Get-LabEvents {
  param([string]$LogName, [int[]]$Id, [string]$ProviderName, [datetime]$FromUtc,
    [datetime]$ToUtc)
  # Local times: Get-WinEvent in Windows PowerShell 5.1 takes a UTC DateTime's hour as a local one.
  $filter = @{ LogName = $LogName; StartTime = $FromUtc.ToLocalTime(); EndTime = $ToUtc.ToLocalTime() }
  if ($null -ne $Id -and $Id.Count -gt 0) { $filter.Id = $Id }
  if (-not [string]::IsNullOrEmpty($ProviderName)) { $filter.ProviderName = $ProviderName }
  $events = @()
  try {
    $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
  } catch {
    if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { return }
    New-LabObject @{
      timeUtc = $null; id = $null; provider = $null; recordId = $null; values = $null
      error = "$($_.FullyQualifiedErrorId): $_"
    }
    return
  }
  foreach ($e in $events) {
    New-LabObject @{
      timeUtc = Format-LabUtc $e.TimeCreated; id = $e.Id; provider = $e.ProviderName
      recordId = $e.RecordId
      values = (@($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' | ')
      error = $null
    }
  }
}

# [CLM] The agent's Application-log entries (1000 to 1003, install.md:722, :859) and the
# service control manager's System-log entries that name the service, in a window.
function Get-LabServiceEvents {
  param([datetime]$FromUtc, [datetime]$ToUtc)
  'Application, source CyberGuardAgent:'
  Get-LabEvents -LogName 'Application' -ProviderName 'CyberGuardAgent' -FromUtc $FromUtc -ToUtc $ToUtc |
    Format-List | Out-String -Width 4096
  'System, Service Control Manager, entries naming CyberGuard:'
  Get-LabEvents -LogName 'System' -ProviderName 'Service Control Manager' -FromUtc $FromUtc -ToUtc $ToUtc |
    Where-Object { "$($_.values)" -match 'CyberGuard' -or $null -ne $_.error } |
    Format-List | Out-String -Width 4096
}

# [CLM] Whether a 4624's target is an account the agent leaves out, as the agent decides it
# (agent/cg-agent/src/logon/mod.rs:195-205, SPEC-020, Operational, item 2): a system or virtual
# account by SID, or a computer account by its trailing $.
function Test-LabExcludedTarget {
  param([string]$Sid, [string]$Name)
  if ($Sid -eq 'S-1-5-18' -or $Sid -eq 'S-1-5-19' -or $Sid -eq 'S-1-5-20') { return $true }
  foreach ($prefix in @('S-1-5-80-', 'S-1-5-82-', 'S-1-5-83-', 'S-1-5-84-', 'S-1-5-90-',
      'S-1-5-96-')) {
    if ($Sid.StartsWith($prefix)) { return $true }
  }
  if ([string]::IsNullOrEmpty($Name)) { return $false }
  $Name.EndsWith('$')
}

# FullLanguage. The Security log's 4624 and 4625 records of a window, the events the agent
# subscribes to (agent/cg-agent/src/logon/subscription.rs:56), each with what the agent makes
# of it: unusable without a TargetUserSid, excluded for a 4624 of an account not a person's
# (mod.rs:134-150). systemTime is the record's TimeCreated/@SystemTime, the agent's `time`.
function Get-LabLogonRecords {
  param([datetime]$FromUtc, [datetime]$ToUtc)
  $events = @()
  try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Security'; Id = 4624, 4625; StartTime = $FromUtc.ToLocalTime(); EndTime = $ToUtc.ToLocalTime()
      } -ErrorAction Stop)
  } catch {
    if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { return }
    New-LabObject @{
      systemTime = $null; eventId = $null; recordId = $null; logonType = $null
      targetUserSid = $null; targetUserName = $null; targetDomainName = $null
      unusable = $null; excluded = $null; error = "$($_.FullyQualifiedErrorId): $_"
    }
    return
  }
  foreach ($e in $events) {
    $x = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in @($x.Event.EventData.Data)) { $data[$d.GetAttribute('Name')] = $d.InnerText }
    $sid = $data['TargetUserSid']
    $name = $data['TargetUserName']
    $type = $null
    if ($data['LogonType'] -match '^[0-9]+$') { $type = [int]$data['LogonType'] }
    $unusable = [string]::IsNullOrEmpty($sid)
    $excluded = $false
    if (-not $unusable -and $e.Id -eq 4624) { $excluded = Test-LabExcludedTarget $sid $name }
    New-LabObject @{
      systemTime = $x.Event.System.TimeCreated.GetAttribute('SystemTime'); eventId = $e.Id
      recordId = $e.RecordId; logonType = $type; targetUserSid = $sid; targetUserName = $name
      targetDomainName = $data['TargetDomainName']; unusable = $unusable; excluded = $excluded
      error = $null
    }
  }
}

# FullLanguage. Writes a window's logon records to logon-records.jsonl and prints their counts,
# before and after -SplitUtc when given; returns the counts.
function Save-LabLogonRecords {
  param($Run, [datetime]$FromUtc, [datetime]$ToUtc, $SplitUtc)
  $records = @(Get-LabLogonRecords -FromUtc $FromUtc -ToUtc $ToUtc)
  foreach ($r in $records) { Add-LabJsonLine $Run 'logon-records.jsonl' $r }
  $counts = @{ records = 0; unusable = 0; excluded = 0; expected = 0; errors = 0
    expectedBefore = 0; expectedAfter = 0 }
  foreach ($r in $records) {
    if ($null -ne $r.error) { $counts.errors++; "error: $($r.error)"; continue }
    $counts.records++
    if ($r.unusable) { $counts.unusable++; continue }
    if ($r.excluded) { $counts.excluded++; continue }
    $counts.expected++
    if ($null -ne $SplitUtc) {
      # SystemTime may carry 9 fractional digits; DateTime reads 7.
      $recordTime = ([datetime]($r.systemTime -replace '(\.[0-9]{7})[0-9]+', '$1')).ToUniversalTime()
      if ($recordTime -lt ([datetime]$SplitUtc).ToUniversalTime()) {
        $counts.expectedBefore++
      } else {
        $counts.expectedAfter++
      }
    }
    '{0} {1} type {2} {3}\{4} {5}' -f $r.systemTime, $r.eventId, $r.logonType,
    $r.targetDomainName, $r.targetUserName, $r.targetUserSid
  }
  'records {0}; unusable {1}; excluded by the agent''s rule {2}; expected on the server {3}' -f
  $counts.records, $counts.unusable, $counts.excluded, $counts.expected
  if ($null -ne $SplitUtc) {
    'expected before {0}: {1}; after it: {2}' -f (Format-LabUtc $SplitUtc), $counts.expectedBefore,
    $counts.expectedAfter
  }
  New-LabObject $counts
}

# [CLM] The allow entries of an SDDL's DACL whose trustee is neither SYSTEM nor Administrators
# and that are not inherit-only: the accounts the DACL opens the object to. The reading stops at
# a conditional entry, whose parentheses it does not follow; the full SDDL is kept beside it.
function Get-LabOtherTrustees {
  param([string]$Sddl)
  if ([string]::IsNullOrEmpty($Sddl)) { return }
  if ($Sddl -notmatch 'D:[A-Z]*((\([^()]*\))*)') { return }
  $entries = $Matches[1]
  if ([string]::IsNullOrEmpty($entries)) { return }
  foreach ($ace in ($entries.Trim('(', ')') -split '\)\(')) {
    $f = $ace -split ';'
    if ($f.Count -lt 6) { $ace; continue }
    $trustee = $f[5]
    if ($f[0] -ne 'A') { continue }
    if ($f[1] -match 'IO') { continue }
    if ($trustee -in @('SY', 'BA', 'S-1-5-18', 'S-1-5-32-544')) { continue }
    $ace
  }
}

# [CLM] The paths of the agent's custody whose owner and DACL the experiments read
# (install.md:795-800, :530), from %ProgramData% down.
function Get-LabCustodyPaths {
  $agent = Get-LabAgentDir
  @(
    $env:ProgramData,
    (Join-Path $env:ProgramData 'CyberGuard'),
    $agent,
    (Join-Path $agent 'agent.toml'),
    (Join-Path $agent 'agent.toml.setup'),
    (Join-Path $agent 'server-ca.pem'),
    (Join-Path $agent 'identity'),
    (Join-Path $agent 'identity\cert.pem'),
    (Join-Path $agent 'identity\key.dat'),
    (Join-Path $agent 'identity\identity.json'),
    (Join-Path $agent 'logs'),
    (Join-Path $agent 'logs\agent.jsonl')
  )
}

# [CLM] Each custody path's owner and DACL as Get-Acl reads them, and the entries that open it to
# another account. Get-Acl reads through MARTA, which can recompute a DACL against its parent;
# the custody verb's show reads the stored descriptor (install.md:618).
function Get-LabAclReading {
  foreach ($path in @(Get-LabCustodyPaths)) {
    $exists = Test-Path -LiteralPath $path
    if (-not $exists) {
      New-LabObject @{ path = $path; exists = $false; owner = $null; sddl = $null; others = $null; error = $null }
      continue
    }
    try {
      $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
      $others = @(Get-LabOtherTrustees $acl.Sddl) -join ' '
      New-LabObject @{ path = $path; exists = $true; owner = $acl.Owner; sddl = $acl.Sddl; others = $others; error = $null }
    } catch {
      New-LabObject @{ path = $path; exists = $true; owner = $null; sddl = $null; others = $null; error = "$($_.FullyQualifiedErrorId): $_" }
    }
  }
}

# [CLM] Where Burn writes a setup run's log: outside the evidence, beside the bootstrap file when
# the run gives one (the runbook's inputs' directory, install.md:367-373, which only SYSTEM and
# Administrators can change, where ../endpoint/common.ps1's Start-LabSetup writes it) and beside
# the setup otherwise (Start-LabSetup's default), named cg-lab-<experiment>-<label>-<UTC
# stamp>.log so that no run's log takes another's name. $null when that path lies in the
# evidence root, or holds a space, which Start-Process would split.
function Get-LabSetupLogPath {
  param($Run, [string]$SetupPath, [string]$Bootstrap, [string]$Label)
  $folder = Split-Path -Parent $SetupPath
  if (-not [string]::IsNullOrEmpty($Bootstrap)) { $folder = Split-Path -Parent $Bootstrap }
  $name = 'cg-lab-{0}-{1}-{2}.log' -f $Run.Experiment, $Label, (Get-LabUtcNow).ToString("yyyyMMdd'T'HHmmss'Z'")
  # Joined as text: Join-Path refuses a drive that is not mounted, as the removable drive a dry
  # run's setupSource may name.
  $path = "$folder".TrimEnd('\') + '\' + $name
  $root = "$($Run.EvidenceRoot)".TrimEnd('\') + '\'
  if ($path.ToLowerInvariant().StartsWith($root.ToLowerInvariant()) -or $path -match '\s') { return $null }
  $path
}

# [CLM] The enrollment token of a bootstrap file, read as ../endpoint/common.ps1's
# Read-LabBootstrapToken reads it (the line token = "..." that install.md:420-442 writes), so that
# a setup's logs can be read for it before they are copied into the evidence: '' when the file
# holds no such line, $null when it cannot be read. The token stays in this process, as the
# runbook's PowerShell holds it (install.md :476): it is never printed, logged or written.
function Get-LabBootstrapToken {
  param([string]$Path)
  $text = $null
  try { $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop } catch { return $null }
  $token = ''
  if ("$text" -match '(?m)^token = "([^"]*)"') { $token = $Matches[1] }
  $text = $null
  $Matches = $null
  $token
}

# [CLM] Whether a log holds the token, read as UTF-8 and as UTF-16 (Burn's log and Windows
# Installer's), as ../endpoint/common.ps1's Test-LabFileHoldsSecret reads it. A log that cannot be
# read counts as one that holds it.
function Test-LabLogHoldsToken {
  param([string]$Path, [string]$Token)
  foreach ($encoding in @('UTF8', 'Unicode')) {
    $text = $null
    try { $text = Get-Content -LiteralPath $Path -Raw -Encoding $encoding -ErrorAction Stop } catch { return $true }
    if ("$text".Contains($Token)) { return $true }
  }
  $false
}

# [CLM] Copies a setup run's logs into the run's burn\ folder, as ../endpoint/common.ps1's
# Copy-LabSetupLogs does: Burn's log and the package logs Burn writes beside it
# (<name>_NNN_<package>.log). When the run gave a bootstrap file, each log is first read for its
# token (install.md:688 says no log holds it; P1.6 keeps no enrollment token in the evidence): a
# log that holds it, or cannot be read for it, is withheld and left where Burn wrote it, and when
# no token line can be read from the bootstrap file every log is withheld. What was copied and
# what was withheld, with the reason, goes to summary.json's setupLogs and, for a withheld log, to
# run.log. Prints a line per log, then the result lines of Burn's log when it was copied
# (install.md:680-688).
function Save-LabSetupLogs {
  param($Run, [string]$Log, [string]$Bootstrap, [string]$Label)
  $leaf = Split-Path -Leaf $Log
  $base = $leaf.Substring(0, $leaf.Length - 4)
  $record = @{ logFolder = (Split-Path -Parent $Log); bootstrap = $Bootstrap; copied = @(); withheld = @() }
  if (-not $Run.Summary.ContainsKey('setupLogs')) { $Run.Summary.setupLogs = @{} }
  $Run.Summary.setupLogs[$Label] = $record
  $token = $null
  $unknown = $false
  if (-not [string]::IsNullOrEmpty($Bootstrap)) {
    $token = Get-LabBootstrapToken $Bootstrap
    $unknown = [string]::IsNullOrEmpty($token)
  }
  $files = @(Get-ChildItem -LiteralPath $record.logFolder -Filter ($base + '*.log') -File -ErrorAction SilentlyContinue)
  if ($files.Count -eq 0) {
    "no setup log at $Log"
    return
  }
  $burn = Join-Path $Run.Dir 'burn'
  if (-not (Test-Path -LiteralPath $burn)) { $null = New-Item -ItemType Directory -Path $burn }
  foreach ($file in $files) {
    $why = $null
    if ($unknown) {
      $why = "no token line can be read from $Bootstrap, so no log is known to be free of the token"
    } elseif (-not [string]::IsNullOrEmpty($token) -and (Test-LabLogHoldsToken $file.FullName $token)) {
      $why = 'it holds the bootstrap file''s token, or cannot be read for it'
    }
    if ($null -ne $why) {
      $record.withheld += ('{0}: {1}' -f $file.Name, $why)
      "withheld: $($file.Name), left in $($record.logFolder): $why"
      continue
    }
    Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $burn $file.Name)
    $record.copied += $file.Name
    "copied: burn\$($file.Name)"
  }
  $token = $null
  if ($record.withheld.Count -gt 0) {
    Write-LabNote $Run ('setup {0}: {1} log(s) withheld from the evidence and left in {2}: {3}' -f
      $Label, $record.withheld.Count, $record.logFolder, ($record.withheld -join '; '))
  }
  if ($record.copied -contains $leaf) {
    Select-String -LiteralPath (Join-Path $burn $leaf) -SimpleMatch -Pattern 'Applied execute package', 'Apply complete', 'Exit code' |
      ForEach-Object { $_.Line }
  }
}

# [CLM] Runs the setup as install.md:458-462 does, with Start-Process -Wait -PassThru, Burn's log
# written outside the evidence (Get-LabSetupLogPath) and then copied into burn\ unless it holds
# the bootstrap file's token, which CG_BOOTSTRAP=<path> among the arguments names
# (Save-LabSetupLogs); prints its exit code, each log copied or withheld, and the result lines of
# Burn's log (install.md:680-688). Returns the exit code, or $null when it did not run or start.
function Invoke-LabSetup {
  param($Run, [string]$SetupPath, [string[]]$Arguments, [string]$Label)
  $bootstrap = $null
  foreach ($argument in @($Arguments)) {
    if ("$argument".StartsWith('CG_BOOTSTRAP=')) { $bootstrap = "$argument".Substring(13) }
  }
  $burnLog = Get-LabSetupLogPath $Run $SetupPath $bootstrap $Label
  $setupArgs = @($Arguments) + @('-log', "$burnLog")
  $outcome = @{ exitCode = $null }
  $description = '{0} {1}; its logs copied into burn\ unless one holds the bootstrap file''s token' -f
    $SetupPath, ($setupArgs -join ' ')
  $null = Invoke-LabStep $Run ('setup-' + $Label) $description {
    if ($null -eq $burnLog) {
      "not run: Burn's log would lie in the evidence root $($Run.EvidenceRoot), or its path holds a space"
      return
    }
    try {
      # -ErrorAction Stop: Invoke-LabStep runs the step with Continue, under which a setup that
      # does not start would leave $p null, read as the exit code 0.
      $p = Start-Process -FilePath $SetupPath -ArgumentList $setupArgs -Wait -PassThru -ErrorAction Stop
      $outcome.exitCode = [int]$p.ExitCode
      'setup exit code: {0} (0x{0:x})' -f $p.ExitCode
    } catch {
      "the setup did not start: $($_.FullyQualifiedErrorId)"
    }
    Save-LabSetupLogs $Run $burnLog $bootstrap $Label
  }
  $outcome.exitCode
}

# FullLanguage. The custody verb's inputs' directory and its executable, as install.md:568-594
# creates and checks them, or the ones already there, checked the same way; the asset is copied
# only when its SHA-256 is SHA256SUMS' line. True when both print what the runbook expects.
function Initialize-LabCustodyDirectory {
  param($Run, [string]$Dir, [string]$Asset, [string]$Sha256)
  $raw = Invoke-LabStep $Run 'custody-directory' "the custody verb's directory $Dir (install.md:568-594)" {
    if (Test-Path -LiteralPath $Dir) {
      "$Dir exists: read as it is"
    } else {
      $security = New-Object System.Security.AccessControl.DirectorySecurity
      $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
      $null = [System.IO.Directory]::CreateDirectory($Dir, $security)
    }
    $item = Get-Item -Force -LiteralPath $Dir
    '{0} {1} {2}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access'),
    @(Get-ChildItem -Force -LiteralPath $Dir).Count
    $exe = Join-Path $Dir 'cg-setup.exe'
    if (-not (Test-Path -LiteralPath $exe)) {
      if ([string]::IsNullOrEmpty($Asset)) { 'no cg-setup.exe in the directory, and no custody asset' }
      else {
        # The asset's bytes are read once and checked against SHA256SUMS before any is written:
        # an asset that does not match leaves nothing in the directory.
        $bytes = [System.IO.File]::ReadAllBytes($Asset)
        $hasher = [System.Security.Cryptography.SHA256]::Create()
        $assetHash = ([System.BitConverter]::ToString($hasher.ComputeHash($bytes))).Replace('-', '')
        $hasher.Dispose()
        if ($assetHash -ne $Sha256) {
          "the asset $Asset has the SHA-256 $assetHash, not $Sha256 of SHA256SUMS: nothing written"
        } else {
          $fileSecurity = New-Object System.Security.AccessControl.FileSecurity
          $fileSecurity.SetSecurityDescriptorSddlForm('O:BA')
          $file = New-Object System.IO.FileStream($exe, [System.IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None, 4096,
            [System.IO.FileOptions]::None, $fileSecurity)
          $file.Write($bytes, 0, $bytes.Length)
          $file.Close()
        }
      }
    }
    if (Test-Path -LiteralPath $exe) {
      $exeItem = Get-Item -Force -LiteralPath $exe
      '{0} {1}' -f $exeItem.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access'),
      ((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash -eq $Sha256)
    }
  }
  if ($Run.DryRun) { return $true }
  $dirOk = $false
  $exeOk = $false
  foreach ($line in @($raw)) {
    $s = "$line"
    if ($s.StartsWith($CgLabCustodyPrintsDirectory + ' ')) { $dirOk = $true }
    if ($s -ceq $CgLabCustodyPrintsExecutable) { $exeOk = $true }
  }
  if (-not ($dirOk -and $exeOk)) {
    Write-LabNote $Run ('the custody directory or its executable does not print what install.md:579 and ' +
      ':596 expect; the verb is not run')
  }
  $dirOk -and $exeOk
}

# [CLM] The custody verb (install.md:613-649): show without -Mode, a dry run with -Mode, the act
# with -Mode and -Plan. Returns its lines; its exit code is the step's last line.
function Invoke-LabCustody {
  param($Run, [string]$Exe, [string]$Mode, [string]$Plan, [string]$Label)
  $verbArgs = @('custody')
  if (-not [string]::IsNullOrEmpty($Mode)) { $verbArgs += "--mode=$Mode" }
  if (-not [string]::IsNullOrEmpty($Plan)) { $verbArgs += "--plan=$Plan" }
  $raw = Invoke-LabStep $Run ('custody-' + $Label) ('{0} {1}' -f $Exe, ($verbArgs -join ' ')) {
    & $Exe @verbArgs
    "custody exit code: $LASTEXITCODE"
  }
  , $raw
}

# [CLM] The word after a keyword at the start of one of the verb's lines: `mode` gives the
# endpoint's mode, `plan` the dry run's 32 digits (install.md:618, :637).
function Get-LabCustodyWord {
  param($Lines, [string]$Keyword)
  foreach ($line in @($Lines)) {
    $s = "$line"
    if ($s -match ('^' + $Keyword + ' ([^ ]+)')) { return $Matches[1] }
  }
  $null
}

# [CLM] The verb's lines that the runbook says to read before acting (install.md:639-640).
function Get-LabCustodyFlags {
  param($Lines)
  foreach ($line in @($Lines)) {
    $s = "$line"
    if ($s -match '^(not-repaired|identity|may-hold-identity|act) ') { $s }
  }
}

# [CLM] Whether a file's SHA-256 is the one given, read with Get-FileHash, Windows' signed module,
# which an App Control policy that admits Windows runs in FullLanguage: a lab script runs no
# executable whose hash is not SHA256SUMS' line. $null when the hash cannot be read.
function Test-LabFileSha256 {
  param([string]$Path, [string]$Sha256)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
  try {
    return ((Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash -eq $Sha256)
  } catch {
    return $null
  }
}

# The lab's Group Policy objects on DC (validation-plan.md:839-841): each is created with a
# comment that begins with this prefix, and Report and Remove act on a GPO of the lab's name
# alone when its comment begins with it, so that no other GPO of the domain is read as the
# lab's or removed.
$CgLabGpoCommentPrefix = 'CyberGuard lab, step 7'

# FullLanguage, on DC. The lab's GPO of that name, or an exception that names why it is not.
function Get-LabGpo {
  param([string]$Name)
  $gpo = Get-GPO -Name $Name -ErrorAction Stop
  if (-not "$($gpo.Description)".StartsWith($CgLabGpoCommentPrefix)) {
    throw ("the GPO $Name's comment does not begin with '$CgLabGpoCommentPrefix': it is not " +
      'the lab''s, and is left as it is')
  }
  $gpo
}

# FullLanguage, on DC. A new GPO's computer settings, as the Group Policy editor leaves them
# (no Group Policy cmdlet writes a security template or an audit policy): the file under the
# GPO's Machine folder in SYSVOL, the extensions' pairs in gPCMachineExtensionNames, and the
# computer version 1 in the directory and in GPT.INI together.
function Set-LabGpoMachineSettings {
  param([string]$GpoId, [string]$Extensions, [string]$RelativePath, [string[]]$Lines,
    [string]$Encoding)
  $domain = Get-ADDomain
  $gpoDn = 'CN={{{0}}},CN=Policies,CN=System,{1}' -f $GpoId, $domain.DistinguishedName
  $gpoPath = '\\{0}\SYSVOL\{0}\Policies\{{{1}}}' -f $domain.DNSRoot, $GpoId
  $target = Join-Path $gpoPath ('Machine\' + $RelativePath)
  $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
  $Lines | Set-Content -LiteralPath $target -Encoding $Encoding
  "written: $target"
  Set-ADObject -Identity $gpoDn -Replace @{ gPCMachineExtensionNames = $Extensions; versionNumber = 1 }
  $gptIni = Join-Path $gpoPath 'GPT.INI'
  $ini = @(Get-Content -LiteralPath $gptIni)
  $hasVersion = $false
  $ini = @($ini | ForEach-Object { if ($_ -match '^Version=') { $hasVersion = $true; 'Version=1' } else { $_ } })
  if (-not $hasVersion) { $ini += 'Version=1' }
  $ini | Set-Content -LiteralPath $gptIni -Encoding Ascii
  Get-ADObject -Identity $gpoDn -Properties gPCMachineExtensionNames, versionNumber |
    Select-Object DistinguishedName, gPCMachineExtensionNames, versionNumber | Format-List
  Get-Content -LiteralPath $gptIni
  Get-Content -LiteralPath $target
}
