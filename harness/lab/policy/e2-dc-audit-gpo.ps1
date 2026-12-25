<#
The audit policy E2 reads, as a Group Policy object on DC. docs/product/validation-plan.md:514-517
(E2: the endpoint's audit settings, of which DC's policy is the one Group Policy applies), :230
(DC's role: Group Policy's audit policy, SPEC-024 :641), :839-841 (P1.4: the GPO of the audit
policy E2 reads, as the script that creates it and the one that removes it) and :450-476 (The
evidence). E2's own reading is install.md:751-788's, in harness/lab/endpoint.

On DC, the lab's domain controller, in an elevated Windows PowerShell 5.1 of a domain
administrator:

  powershell -NoProfile -ExecutionPolicy Bypass -File e2-dc-audit-gpo.ps1 -ParameterFile <DC's
    parameter file> -Action Create|Report|Remove [-DryRun]

The lab guard runs first (README.md): the mark names DC and this computer, and the parameter
file is DC's. The parameter file gives commit, tree and evidenceRoot, and for Create and Report
e2AuditLinkTarget, the distinguished name the GPO is linked to: the domain (DC=cglab,DC=internal),
so that it applies to every member and to DC, or an organizational unit.

- Create: a new GPO named "CG-Lab E2 Audit Policy", its comment the lab's, whose only setting is
  the advanced audit policy of the two subcategories the agent's logon events need
  (install.md:759-764): Logon, {0CCE9215-69AE-11D9-BED3-505054503030}, success and failure
  (4624, 4625), and Account Lockout, {0CCE9217-69AE-11D9-BED3-505054503030}, success and failure
  (its failures are 4625). It becomes the GPO's Machine\Microsoft\Windows NT\Audit\audit.csv in
  SYSVOL, in the format auditpol /backup writes; the advanced audit extension's pair of GUIDs is
  set in gPCMachineExtensionNames, and the version becomes 1 in AD and in GPT.INI, as the Group
  Policy editor leaves them. It applies to Authenticated Users, as a new GPO does, and is linked
  to e2AuditLinkTarget. It sets no security option ("Audit: Force audit policy subcategory
  settings" among them): what each machine applies is E2's reading of the effective policy.
- Report: the GPO's report (Get-GPOReport, XML), its permissions and the target's links.
- Remove: Remove-GPO, which also removes its links, of the lab's GPO alone: one whose comment
  does not begin with the lab's prefix is left as it is. What a member keeps of the settings
  after the removal is read with auditpol, not assumed; the members go back to their
  checkpoints.

Where the scripted GPO does not apply (E2's reading shows the subcategories otherwise), the same
two settings are made by hand in the Group Policy Management editor: Computer Configuration,
Policies, Windows Settings, Security Settings, Advanced Audit Policy Configuration, Audit
Policies, Logon/Logoff, Audit Logon and Audit Account Lockout; the run records it.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [string]$Action,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869): nothing runs before it.
$lab = Assert-LabHost -Roles @('DC') -ParameterFile $ParameterFile
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry

$GpoName = 'CG-Lab E2 Audit Policy'
$actions = @('Create', 'Report', 'Remove')
if ($actions -notcontains $Action) { Stop-LabUsage ('-Action is one of ' + ($actions -join ', ')) }
$LinkTarget = $null
if ($Action -eq 'Create' -or $Action -eq 'Report') {
  $LinkTarget = Get-LabParam $lab 'e2AuditLinkTarget'
  if ($LinkTarget -notmatch '^(OU=[^,]+,)*DC=[^,]+(,DC=[^,]+)*$') {
    Stop-LabUsage 'e2AuditLinkTarget is the domain''s or an organizational unit''s distinguished name, DC=... or OU=...,DC=...'
  }
}

# audit.csv as auditpol /backup writes it: the subcategory's English name, its GUID, and the
# setting value 3, success and failure.
$auditLines = @(
  'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
  ',System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3',
  ',System,Audit Account Lockout,{0cce9217-69ae-11d9-bed3-505054503030},Success and Failure,,3'
)

Assert-LabElevated $dry
if (-not $dry) {
  $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
  if ($role -ne 4 -and $role -ne 5) { Stop-LabRefusal "this computer's domain role is $role, not a domain controller (4 or 5)" }
}
$run = New-LabRun -Experiment 'e2' -Machine $lab.Role -Phase ('audit-gpo-' + $Action) -EvidenceRoot $values.EvidenceRoot -DryRun $dry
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
    $null = Invoke-LabStep $run 'check' "the link target $LinkTarget, and no GPO named $GpoName" {
      $target = Get-ADObject -Identity $LinkTarget
      "link target: $($target.DistinguishedName) ($($target.ObjectClass))"
      if ($target.ObjectClass -ne 'domainDNS' -and $target.ObjectClass -ne 'organizationalUnit') {
        throw "$LinkTarget is neither the domain nor an organizational unit"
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
    $null = Invoke-LabStep $run 'gpo' "New-GPO $GpoName" {
      $gpo = New-GPO -Name $GpoName -Comment "$CgLabGpoCommentPrefix E2, commit $($values.Commit)"
      $state.gpoId = "$($gpo.Id)"
      "GPO id: {$($state.gpoId)}"
      Get-GPPermission -Guid $gpo.Id -All | ForEach-Object { '{0} {1}' -f $_.Trustee.Name, $_.Permission }
    }
    $null = Invoke-LabStep $run 'settings' 'audit.csv in SYSVOL, the advanced audit extension in gPCMachineExtensionNames, version 1' {
      # The advanced audit policy's client-side extension and its editor's tool extension.
      $extensions = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
      Set-LabGpoMachineSettings -GpoId $state.gpoId -Extensions $extensions `
        -RelativePath 'Microsoft\Windows NT\Audit\audit.csv' -Lines $auditLines -Encoding Ascii
      $state.settingsDone = $true
    }
    if (-not $dry -and -not $state.settingsDone) {
      Write-LabNote $run ('the GPO {' + $state.gpoId + '} is not complete and is not linked: ' +
        'e2-dc-audit-gpo.ps1 -Action Remove, then Create again')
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
    $run.Summary.next = @('on each member and on DC: gpupdate /target:computer /force, then E2''s audit reading')
  }
  'Report' {
    $null = Invoke-LabStep $run 'report' "the GPO $GpoName, its permissions and the links of $LinkTarget" {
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
      'removed; what each member keeps of its settings is read with auditpol after a gpupdate'
    }
    $run.Summary.gpoId = $state.gpoId
  }
}

Save-LabSummary $run
exit 0
