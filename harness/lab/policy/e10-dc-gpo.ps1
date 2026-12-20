<#
E10 of step 7's validation plan: a policy that re-applies %ProgramData%'s ACLs, on the domain
controller. docs/product/validation-plan.md:667-679 (E10; its step 1, :671-672, a Group Policy
object on DC), :839-841 (P1.4: what DC applies, created and removed by a script) and :450-476
(The evidence).

On DC, the lab's domain controller (validation-plan.md:230), in an elevated Windows PowerShell 5.1
of a domain administrator:

  powershell -NoProfile -ExecutionPolicy Bypass -File e10-dc-gpo.ps1 -ParameterFile <DC's parameter
    file> -Action Create|Report|Remove [-TemplatePath <filled template>] [-DryRun]

The lab guard runs first (README.md): the mark names DC and this computer, and the parameter
file is DC's. The parameter file gives commit, tree and evidenceRoot, and for Create
e10TargetComputer (V-10's computer name, or V-11's where there is no V-10) and e10LinkTarget
(the organizational unit's distinguished name); Report reads e10LinkTarget.

- Create: a new GPO named "CG-Lab E10 ProgramData ACL", its comment the lab's, whose only setting
  is the security template e10-endpoint.ps1 -Phase Before filled (-TemplatePath, that run's
  output): %ProgramData%'s DACL with propagation mode 2, "Replace existing permissions on all
  subfolders and files with inheritable permissions". It is applied by e10TargetComputer alone
  (Authenticated Users keep read, the computer gets apply), so that no other machine of the
  domain, PE and DC among them, applies it, and linked to e10LinkTarget, an organizational unit
  that holds that computer and no domain controller. The template becomes the GPO's
  Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf in SYSVOL, the security extension's pair of
  GUIDs is set in the GPO's gPCMachineExtensionNames, and its version becomes 1 in AD and in
  GPT.INI, as the Group Policy editor's import of a template would leave them.
- Report: the GPO's report (Get-GPOReport, XML), its permissions and the OU's inheritance.
- Remove: Remove-GPO, which also removes its links, of the lab's GPO alone: one whose comment
  does not begin with the lab's prefix is left as it is. The permissions the policy wrote stay on
  the endpoint's disk: the endpoint goes back to its checkpoint (README.md).

The template is refused (2) unless it holds the [Unicode], [Version] and [File Security] lines of
e10-programdata-replace.inf alone, with one entry for "%SystemDrive%\ProgramData", mode 2.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [string]$Action,
  [string]$TemplatePath,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869): nothing runs before it.
$lab = Assert-LabHost -Roles @('DC') -ParameterFile $ParameterFile
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry

$GpoName = 'CG-Lab E10 ProgramData ACL'
$actions = @('Create', 'Report', 'Remove')
if ($actions -notcontains $Action) { Stop-LabUsage ('-Action is one of ' + ($actions -join ', ')) }
$TargetComputer = $null
$LinkTarget = $null
if ($Action -eq 'Create') {
  Assert-LabFile '-TemplatePath' $TemplatePath $dry
  $TargetComputer = Get-LabParam $lab 'e10TargetComputer'
  if ($TargetComputer -notmatch '^[A-Za-z0-9-]{1,15}$') { Stop-LabUsage 'e10TargetComputer is the endpoint''s computer name' }
}
if ($Action -eq 'Create' -or $Action -eq 'Report') {
  $LinkTarget = Get-LabParam $lab 'e10LinkTarget'
  if ($LinkTarget -notmatch '^OU=[^,]+(,OU=[^,]+)*(,DC=[^,]+)+$') {
    Stop-LabUsage 'e10LinkTarget is an organizational unit''s distinguished name, OU=...,DC=...'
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
$templateLines = @()
if ($Action -eq 'Create' -and -not $dry) { $templateLines = Read-E10Template $TemplatePath }

Assert-LabElevated $dry
if (-not $dry) {
  $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
  if ($role -ne 4 -and $role -ne 5) { Stop-LabRefusal "this computer's domain role is $role, not a domain controller (4 or 5)" }
}
$run = New-LabRun -Experiment 'e10' -Machine $lab.Role -Phase ('dc-' + $Action) -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab
$state = @{ gpoId = '<GPO id>'; checked = $false; settingsDone = $false; isLab = $false }

$null = Invoke-LabStep $run 'build' 'the commit and tree' {
  "commit $($values.Commit)"
  "tree $($values.Tree)"
}
$null = Invoke-LabStep $run 'modules' 'the GroupPolicy and ActiveDirectory modules' {
  Import-Module GroupPolicy -ErrorAction Stop
  Import-Module ActiveDirectory -ErrorAction Stop
  $d = Get-ADDomain
  "domain: $($d.DNSRoot) ($($d.NetBIOSName)), $($d.DistinguishedName)"
}

switch ($Action) {
  'Create' {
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
      $gpo = New-GPO -Name $GpoName -Comment "$CgLabGpoCommentPrefix E10, commit $($values.Commit)"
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
      # The security settings' client-side extension and its editor's tool extension.
      $extensions = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
      Set-LabGpoMachineSettings -GpoId $state.gpoId -Extensions $extensions `
        -RelativePath 'Microsoft\Windows NT\SecEdit\GptTmpl.inf' -Lines $templateLines -Encoding Unicode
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
    $null = Invoke-LabStep $run 'report' 'Get-GPOReport (XML)' {
      $report = Join-Path $run.Dir 'gpo-report.xml'
      Get-GPOReport -Guid $state.gpoId -ReportType Xml -Path $report
      "report: $report"
    }
    $run.Summary.gpoId = $state.gpoId
    $run.Summary.next = @("on $TargetComputer`: e10-endpoint.ps1 -ParameterFile <its parameter file> -Phase Apply",
      'in the Group Policy Management Console: the GPO''s Security Settings, File System, shows ' +
      '%SystemDrive%\ProgramData with "Replace existing permissions on all subfolders and files ' +
      'with inheritable permissions" (record it)')
  }
  'Report' {
    $null = Invoke-LabStep $run 'report' "the GPO $GpoName, its permissions and the OU's inheritance" {
      $gpo = Get-LabGpo $GpoName
      $gpo | Format-List DisplayName, Id, Description, GpoStatus, CreationTime, ModificationTime, Computer
      $report = Join-Path $run.Dir 'gpo-report.xml'
      Get-GPOReport -Guid $gpo.Id -ReportType Xml -Path $report
      "report: $report"
      Get-GPPermission -Guid $gpo.Id -All | ForEach-Object { '{0} {1}' -f $_.Trustee.Name, $_.Permission }
      Get-GPInheritance -Target $LinkTarget | Format-List
    }
  }
  'Remove' {
    $null = Invoke-LabStep $run 'check' "the GPO $GpoName is the lab's: its comment begins with '$CgLabGpoCommentPrefix'" {
      $gpo = Get-LabGpo $GpoName
      $state.gpoId = "$($gpo.Id)"
      "GPO id: {$($state.gpoId)}; comment: $($gpo.Description)"
      $state.isLab = $true
    }
    if (-not $dry -and -not $state.isLab) {
      Write-LabNote $run 'no GPO of the lab''s name and comment: nothing removed'
      Save-LabSummary $run
      exit 1
    }
    $null = Invoke-LabStep $run 'remove' "Remove-GPO {$($state.gpoId)}, its links with it" {
      Remove-GPO -Guid $state.gpoId
      'removed; the endpoint keeps the permissions the policy wrote until it goes back to its checkpoint'
    }
    $run.Summary.gpoId = $state.gpoId
  }
}

Save-LabSummary $run
exit 0
