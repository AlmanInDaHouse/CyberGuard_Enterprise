# E3's trigger on a domain member (docs/product/validation-plan.md :555-557): the computer-
# startup script a Group Policy object assigns, which runs e3-system-run.ps1 as SYSTEM before
# anyone signs in. It runs on DC, the lab's domain controller (:230), elevated, with Windows'
# GroupPolicy and ActiveDirectory modules, which a controller holds.
#
#   -Action create  a GPO named CG-Lab-E3-Startup-<Computer>: its Scripts (Startup) entry runs
#                   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File
#                   <e3MemberInputsDir>\e3-system-run.ps1, which reads e3-params.json beside it;
#                   "Always wait for the network at computer startup and logon"
#                   (SyncForegroundPolicy = 1), so that the script runs before the logon screen;
#                   applied to that computer alone (Authenticated Users keep read, the computer
#                   gets apply); linked to the parameter file's e3LinkTarget, the domain by
#                   default. It writes the script's scripts.ini (UTF-16, as the Group Policy editor
#                   does), adds the scripts extension to gPCMachineExtensionNames and raises the
#                   GPO's version in the directory and in GPT.INI together. A failure after the GPO
#                   exists removes it again (Remove-GPO, which removes its links and its SYSVOL
#                   folder), so that no half-made GPO stays.
#   -Action remove  removes that GPO and its links, after E3's run on the computer.
#   -Action show    saves the GPO's XML report.
# Each action saves the GPO's XML report as its evidence. The scripts are a computer-startup
# script's files on the endpoint, in its inputs' directory (the parameter file's
# e3MemberInputsDir, C:\CyberGuardSetup by default), which ../endpoint/e3-arm.ps1 places; the
# endpoint then runs gpupdate (e3-arm.ps1 -Trigger gpo). Where this script cannot write the GPO,
# the Group Policy Management editor makes the same entry by hand: Computer Configuration,
# Policies, Windows Settings, Scripts (Startup/Shutdown), Startup, Add: the script name and
# parameters above.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-dc-gpo.ps1 -ParameterFile <DC's file>
#     -Action create|remove|show -Computer <the endpoint's name> [-DryRun]
#
# -Computer must be one of the parameter file's e3Members, the lab's endpoints DC may target.
#
# Role: DC alone. P1.4 places the GPO of E3's trigger here, in policy/, with DC's other GPOs.
# It dot-sources ../endpoint/common.ps1, the guard and the evidence of E3's endpoint scripts,
# whose run it prepares: the two folders travel together (../README.md).
# Exit codes: 0 done, 1 failed, 2 refused before the first action, with one line naming the
# reason.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('create', 'remove', 'show')]
    [string]$Action = 'show',
    [string]$Computer,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\endpoint\common.ps1')

# DC's keys of E3 (../README.md, *The parameter files*), checked here before the first action:
# e3Members, the endpoints' computer names; e3MemberInputsDir, their inputs' directory; and
# e3LinkTarget, a distinguished name. The last two are optional.
Enter-Lab -Experiment 'e3' -Step "gpo-$Action" -Roles 'DC' -ParameterFile $ParameterFile -Require 'e3Members' -DryRun:$DryRun -Parameters $PSBoundParameters -Usage {
    param($given)
    $members = @(Get-LabProp $given 'e3Members')
    if (-not (Test-LabParameterValue -Kind 'computers' -Value $members)) { return "the parameter file's e3Members is not a list of computer names: '$($members -join ', ')'" }
    $inputs = Get-LabProp $given 'e3MemberInputsDir'
    if ($null -ne $inputs -and -not (Test-LabParameterValue -Kind 'directory' -Value $inputs)) { return "the parameter file's e3MemberInputsDir is not an absolute local folder without spaces: '$inputs'" }
    $link = Get-LabProp $given 'e3LinkTarget'
    if ($null -ne $link -and -not (Test-LabParameterValue -Kind 'text' -Value $link)) { return "the parameter file's e3LinkTarget is empty" }
    if ($members -notcontains $Computer) { return "-Computer '$Computer' is not one of the parameter file's e3Members ($($members -join ', '))" }
}

$memberDir = Get-LabParam 'e3MemberInputsDir'
if (-not $memberDir) { $memberDir = 'C:\CyberGuardSetup' }
$ScriptPath = Join-Path $memberDir 'e3-system-run.ps1'
$LinkTarget = Get-LabParam 'e3LinkTarget'
$name = "CG-Lab-E3-Startup-$Computer"
$powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$parameters = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ScriptPath"
$scriptsPair = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'

# The extension pairs of gPCMachineExtensionNames with the scripts' added, sorted by GUID.
function Join-ExtensionNames {
    param([string]$Current, [string]$Pair)
    $groups = @([regex]::Matches("$Current", '\[[^\]]*\]') | ForEach-Object { $_.Value })
    if ($groups -notcontains $Pair) { $groups += $Pair }
    return (($groups | Sort-Object { $_.ToUpperInvariant() }) -join '')
}

function Save-Report {
    param([string]$Label)
    Invoke-LabAction -Describe "save the XML report of $name" -Action {
        if (Get-GPO -Name $name -ErrorAction SilentlyContinue) {
            Get-GPOReport -Name $name -ReportType Xml -Path (Join-Path $script:Lab.Evidence "gpo-$Label.xml")
        } else {
            Add-LabResult -Name "GPO $name exists" -Observed $false
        }
    }
}

try {
    if (-not (Test-LabDry)) {
        Import-Module GroupPolicy
        Import-Module ActiveDirectory
        $domain = Get-ADDomain
        if (-not $LinkTarget) { $LinkTarget = $domain.DistinguishedName }
    }
    switch ($Action) {
        'show' { Save-Report -Label 'show' }
        'remove' {
            Invoke-LabAction -Describe "remove the GPO $name and its links" -Action {
                if (Get-GPO -Name $name -ErrorAction SilentlyContinue) { Remove-GPO -Name $name }
                Add-LabResult -Name "GPO $name removed" -Observed (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) -Expected $true
            }
        }
        'create' {
            Invoke-LabAction -Describe "create the GPO $name, its startup script $powershell $parameters, SyncForegroundPolicy = 1, applied to $Computer alone, linked to $LinkTarget" -Action {
                if (Get-GPO -Name $name -ErrorAction SilentlyContinue) { Exit-Lab -Code 1 -Message "the GPO $name exists: -Action remove first" }
                $member = Get-ADComputer -Identity $Computer
                Write-LabLog "the computer: $($member.DistinguishedName)"
                $gpo = New-GPO -Name $name -Comment 'cg-lab E3: the agent''s setup run as SYSTEM at startup (docs/product/validation-plan.md, E3)'
                $made = $false
                try {
                    [void](Set-GPRegistryValue -Name $name -Key 'HKLM\Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' -ValueName 'SyncForegroundPolicy' -Type DWord -Value 1)
                    $guid = '{' + $gpo.Id.ToString().ToUpperInvariant() + '}'
                    $policy = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\$guid"
                    $scripts = Join-Path $policy 'Machine\Scripts'
                    foreach ($folder in 'Startup', 'Shutdown') { [void][System.IO.Directory]::CreateDirectory((Join-Path $scripts $folder)) }
                    $ini = "[Startup]`r`n0CmdLine=$powershell`r`n0Parameters=$parameters`r`n"
                    [System.IO.File]::WriteAllText((Join-Path $scripts 'scripts.ini'), $ini, [System.Text.Encoding]::Unicode)
                    $object = Get-ADObject -Identity $gpo.Path -Properties versionNumber, gPCMachineExtensionNames
                    $merged = Join-ExtensionNames -Current "$($object.gPCMachineExtensionNames)" -Pair $scriptsPair
                    $version = [int]$object.versionNumber + 1
                    Set-ADObject -Identity $gpo.Path -Replace @{ versionNumber = $version; gPCMachineExtensionNames = $merged }
                    $gptIni = Join-Path $policy 'GPT.INI'
                    $lines = @()
                    if ([System.IO.File]::Exists($gptIni)) { $lines = @([System.IO.File]::ReadAllLines($gptIni)) }
                    if (-not ($lines | Where-Object { $_ -match '^\[General\]' })) { $lines = @('[General]') + $lines }
                    if ($lines | Where-Object { $_ -match '^Version=' }) {
                        $lines = @($lines | ForEach-Object { if ($_ -match '^Version=') { "Version=$version" } else { $_ } })
                    } else {
                        $lines += "Version=$version"
                    }
                    [System.IO.File]::WriteAllText($gptIni, (($lines -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)
                    Add-LabResult -Name 'GPO version (directory and GPT.INI)' -Observed $version
                    Add-LabResult -Name 'gPCMachineExtensionNames' -Observed $merged
                    $authenticated = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
                    [void](Set-GPPermission -Name $name -TargetName $authenticated -TargetType Group -PermissionLevel GpoRead -Replace)
                    [void](Set-GPPermission -Name $name -TargetName $Computer -TargetType Computer -PermissionLevel GpoApply)
                    [void](New-GPLink -Name $name -Target $LinkTarget -LinkEnabled Yes)
                    $made = $true
                    Add-LabResult -Name "GPO $name created and linked" -Observed $guid
                } finally {
                    if (-not $made) {
                        Write-LabLog "the GPO $name was not completed: removed again"
                        Remove-GPO -Name $name -ErrorAction SilentlyContinue
                        Add-LabResult -Name "half-made GPO $name removed" -Observed (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) -Expected $true
                    }
                }
            }
            Save-Report -Label 'created'
            Write-LabLog "next, on ${Computer}: e3-arm.ps1 -Trigger gpo, which runs gpupdate and reads gpresult"
        }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
