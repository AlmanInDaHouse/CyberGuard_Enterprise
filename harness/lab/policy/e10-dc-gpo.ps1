<#
E10 of step 7's validation plan: a policy that re-applies %ProgramData%'s ACLs, on the domain
controller. docs/product/validation-plan.md:462-474 (E10; its step 1, :466-467, a Group Policy
object on DC) and :253-274 (The evidence).

On DC, the lab's domain controller (validation-plan.md:57), in an elevated Windows PowerShell 5.1
of a domain administrator:

  powershell -NoProfile -ExecutionPolicy Bypass -File e10-dc-gpo.ps1 -LabHost <name> -Machine DC
    -Commit <sha> -Tree <sha> -Action Create|Report|Remove [-GpoName <name>]
    [-TemplatePath <filled template>] [-TargetComputer <V-10's computer name>]
    [-LinkTarget <the OU's distinguished name>] [-EvidenceRoot C:\cg-evidence] [-DryRun]

- Create: a new GPO, named -GpoName ("CG-Lab E10 ProgramData ACL" by default), whose only
  setting is the security template e10-endpoint.ps1 -Phase Before filled: %ProgramData%'s DACL
  with propagation mode 2, "Replace existing permissions on all subfolders and files with
  inheritable permissions". It is applied by -TargetComputer alone (Authenticated Users keep
  read, the computer gets apply) and linked to -LinkTarget, an organizational unit that holds
  that computer and no domain controller. The template becomes the GPO's
  Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf in SYSVOL, the security extension's pair of
  GUIDs is set in the GPO's gPCMachineExtensionNames, and its version becomes 1 in AD and in
  GPT.INI, as the Group Policy editor's import of a template would leave them.
- Report: the GPO's report (Get-GPOReport, XML), its permissions and the OU's inheritance.
- Remove: Remove-GPO, which also removes its links. The permissions the policy wrote stay on the
  endpoint's disk: the endpoint goes back to its checkpoint (README.md).

The template is refused (2) unless it holds the [Unicode], [Version] and [File Security] lines of
e10-programdata-replace.inf alone, with one entry for "%SystemDrive%\ProgramData", mode 2.

Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
#>
[CmdletBinding()]
param(
  [string]$LabHost,
  [string]$Machine = 'DC',
  [string]$Commit,
  [string]$Tree,
  [string]$Action,
  [string]$GpoName = 'CG-Lab E10 ProgramData ACL',
  [string]$TemplatePath,
  [string]$TargetComputer,
  [string]$LinkTarget,
  [string]$EvidenceRoot = 'C:\cg-evidence',
  [switch]$DryRun
)

# The lab guard (README.md): -LabHost names this computer and the lab marker exists, or nothing
# runs, so that the script never acts on the development host.
$labMarker = 'C:\cg-lab\lab-host.marker'
if ([string]::IsNullOrEmpty($LabHost) -or ($LabHost -ne $env:COMPUTERNAME) -or
  -not (Test-Path -LiteralPath $labMarker -PathType Leaf)) {
  Write-Host (('refused: -LabHost must name this computer ({0}) and {1} must exist; the lab''s ' +
      'scripts run on a lab machine alone') -f $env:COMPUTERNAME, $labMarker)
  exit 3
}

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

$actions = @('Create', 'Report', 'Remove')
if ($actions -notcontains $Action) { Stop-LabUsage ('-Action is one of ' + ($actions -join ', ')) }
Assert-LabLabel 'Machine' $Machine
Assert-LabSha 'Commit' $Commit
Assert-LabSha 'Tree' $Tree
Assert-LabEvidenceRoot $EvidenceRoot
if ($GpoName -notmatch '^[A-Za-z0-9 ._-]{1,64}$') { Stop-LabUsage '-GpoName is letters, digits, spaces, dots, dashes' }
$dry = $DryRun.IsPresent
if ($Action -eq 'Create') {
  Assert-LabFile 'TemplatePath' $TemplatePath $dry
  if ($TargetComputer -notmatch '^[A-Za-z0-9-]{1,15}$') { Stop-LabUsage '-TargetComputer is the endpoint''s computer name' }
}
if ($Action -eq 'Create' -or $Action -eq 'Report') {
  if ($LinkTarget -notmatch '^OU=[^,]+(,OU=[^,]+)*(,DC=[^,]+)+$') {
    Stop-LabUsage '-LinkTarget is an organizational unit''s distinguished name, OU=...,DC=...'
  }
}

# The template's lines, comments and blank lines left out, checked against
# e10-programdata-replace.inf's shape; the [File Security] entry's DACL is returned.
function Read-E10Template {
  param([string]$Path)
  $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_ -notmatch '^\s*(;|$)' } |
      ForEach-Object { $_.Trim() })
  $expected = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1',
    '[File Security]')
  if ($lines.Count -ne 7) { Stop-LabUsage "the template has $($lines.Count) lines, not 7" }
  for ($i = 0; $i -lt 6; $i++) {
    if ($lines[$i] -cne $expected[$i]) { Stop-LabUsage "the template's line $($i + 1) is not $($expected[$i])" }
  }
  if ($lines[6] -notmatch '^"%SystemDrive%\\ProgramData",2,"(D:[A-Z]*\([^"]+)"$') {
    Stop-LabUsage 'the template''s entry is not "%SystemDrive%\ProgramData",2,"D:..."'
  }
  , $lines
}

$run = New-LabRun -Experiment 'e10' -Machine $Machine -Phase ('dc-' + $Action) -EvidenceRoot $EvidenceRoot -DryRun $dry
Assert-LabElevated $run
if (-not $dry) {
  $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
  if ($role -ne 4 -and $role -ne 5) { Stop-LabRefusal "this computer's domain role is $role, not a domain controller (4 or 5)" }
}
$state = @{ gpoId = '<GPO id>'; checked = $false; settingsDone = $false }

$null = Invoke-LabStep $run 'build' 'the commit and tree' {
  "commit $Commit"
  "tree $Tree"
}
$null = Invoke-LabStep $run 'modules' 'the GroupPolicy and ActiveDirectory modules' {
  Import-Module GroupPolicy -ErrorAction Stop
  Import-Module ActiveDirectory -ErrorAction Stop
  $d = Get-ADDomain
  "domain: $($d.DNSRoot) ($($d.NetBIOSName)), $($d.DistinguishedName)"
}

switch ($Action) {
  'Create' {
    $templateLines = @()
    if (-not $dry) { $templateLines = Read-E10Template $TemplatePath }
    $null = Invoke-LabStep $run 'check' "the template, the OU $LinkTarget, the computer $TargetComputer and the domain controllers" {
      $templateLines
      "template sha256: $((Get-FileHash -Algorithm SHA256 -LiteralPath $TemplatePath).Hash.ToLowerInvariant())"
      $null = Get-ADOrganizationalUnit -Identity $LinkTarget
      $computer = Get-ADComputer -Identity $TargetComputer
      "computer: $($computer.DistinguishedName)"
      $ignoreCase = [System.StringComparison]::OrdinalIgnoreCase
      if (-not $computer.DistinguishedName.EndsWith(",$LinkTarget", $ignoreCase)) {
        throw "$TargetComputer is not under $LinkTarget"
      }
      foreach ($dc in @(Get-ADDomainController -Filter *)) {
        "domain controller: $($dc.ComputerObjectDN)"
        if ($dc.ComputerObjectDN.EndsWith(",$LinkTarget", $ignoreCase)) { throw "a domain controller is under $LinkTarget" }
      }
      if ($null -ne (Get-GPO -Name $GpoName -ErrorAction SilentlyContinue)) { throw "a GPO named $GpoName exists" }
      $state.checked = $true
      'checked'
    }
    if (-not $dry -and -not $state.checked) {
      Write-LabNote $run 'the checks failed: nothing created'
      Save-LabSummary $run
      exit 1
    }
    $null = Invoke-LabStep $run 'gpo' "New-GPO $GpoName, applied by $TargetComputer alone" {
      $gpo = New-GPO -Name $GpoName -Comment "CyberGuard lab, step 7 E10, commit $Commit"
      $state.gpoId = "$($gpo.Id)"
      "GPO id: {$($state.gpoId)}"
      # Authenticated Users by its SID, whose name Windows localizes.
      $sid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-11'
      $authenticated = ($sid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
      $null = Set-GPPermission -Guid $gpo.Id -TargetName $authenticated -TargetType Group -PermissionLevel GpoRead -Replace
      $null = Set-GPPermission -Guid $gpo.Id -TargetName $TargetComputer -TargetType Computer -PermissionLevel GpoApply
      Get-GPPermission -Guid $gpo.Id -All | ForEach-Object { '{0} {1}' -f $_.Trustee.Name, $_.Permission }
    }
    $null = Invoke-LabStep $run 'settings' 'GptTmpl.inf in SYSVOL, the security extension in gPCMachineExtensionNames, version 1' {
      $domain = Get-ADDomain
      $gpoDn = 'CN={{{0}}},CN=Policies,CN=System,{1}' -f $state.gpoId, $domain.DistinguishedName
      $gpoPath = '\\{0}\SYSVOL\{0}\Policies\{{{1}}}' -f $domain.DNSRoot, $state.gpoId
      $secEdit = Join-Path $gpoPath 'Machine\Microsoft\Windows NT\SecEdit'
      $null = New-Item -ItemType Directory -Path $secEdit -Force
      $templateLines | Set-Content -LiteralPath (Join-Path $secEdit 'GptTmpl.inf') -Encoding Unicode
      "written: $(Join-Path $secEdit 'GptTmpl.inf')"
      # The security settings' client-side extension and its editor's tool extension.
      $extensions = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
      Set-ADObject -Identity $gpoDn -Replace @{ gPCMachineExtensionNames = $extensions; versionNumber = 1 }
      $gptIni = Join-Path $gpoPath 'GPT.INI'
      $ini = @(Get-Content -LiteralPath $gptIni)
      $hasVersion = $false
      $ini = @($ini | ForEach-Object { if ($_ -match '^Version=') { $hasVersion = $true; 'Version=1' } else { $_ } })
      if (-not $hasVersion) { $ini += 'Version=1' }
      $ini | Set-Content -LiteralPath $gptIni -Encoding Ascii
      Get-ADObject -Identity $gpoDn -Properties gPCMachineExtensionNames, versionNumber |
        Select-Object DistinguishedName, gPCMachineExtensionNames, versionNumber | Format-List
      Get-Content -LiteralPath $gptIni
      $state.settingsDone = $true
    }
    if (-not $dry -and -not $state.settingsDone) {
      Write-LabNote $run ('the GPO {' + $state.gpoId + '} is not complete and is not linked: ' +
        'e10-dc-gpo.ps1 -Action Remove, then Create again')
      Save-LabSummary $run
      exit 1
    }
    $null = Invoke-LabStep $run 'link' "New-GPLink to $LinkTarget" {
      New-GPLink -Guid $state.gpoId -Target $LinkTarget -LinkEnabled Yes | Format-List
    }
    $null = Invoke-LabStep $run 'report' 'Get-GPOReport (XML) and the GptTmpl.inf read back' {
      $report = Join-Path $run.Dir 'gpo-report.xml'
      Get-GPOReport -Guid $state.gpoId -ReportType Xml -Path $report
      "report: $report"
      $domain = Get-ADDomain
      Get-Content -LiteralPath ('\\{0}\SYSVOL\{0}\Policies\{{{1}}}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' -f
        $domain.DNSRoot, $state.gpoId)
    }
    $run.Summary.gpoId = $state.gpoId
    $run.Summary.next = @("on $TargetComputer`: e10-endpoint.ps1 -Phase Apply",
      'in the Group Policy Management Console: the GPO''s Security Settings, File System, shows ' +
      '%SystemDrive%\ProgramData with "Replace existing permissions on all subfolders and files ' +
      'with inheritable permissions" (record it)')
  }
  'Report' {
    $null = Invoke-LabStep $run 'report' "the GPO $GpoName, its permissions and the OU's inheritance" {
      $gpo = Get-GPO -Name $GpoName
      $gpo | Format-List DisplayName, Id, GpoStatus, CreationTime, ModificationTime, Computer
      $report = Join-Path $run.Dir 'gpo-report.xml'
      Get-GPOReport -Guid $gpo.Id -ReportType Xml -Path $report
      "report: $report"
      Get-GPPermission -Guid $gpo.Id -All | ForEach-Object { '{0} {1}' -f $_.Trustee.Name, $_.Permission }
      Get-GPInheritance -Target $LinkTarget | Format-List
    }
  }
  'Remove' {
    $null = Invoke-LabStep $run 'remove' "Remove-GPO $GpoName, its links with it" {
      $gpo = Get-GPO -Name $GpoName
      "GPO id: {$($gpo.Id)}"
      Remove-GPO -Guid $gpo.Id
      'removed; the endpoint keeps the permissions the policy wrote until it goes back to its checkpoint'
    }
  }
}

Save-LabSummary $run
exit 0
