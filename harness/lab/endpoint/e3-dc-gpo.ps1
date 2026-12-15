# E3's trigger on a domain member (docs/product/validation-plan.md :350-352): the computer-
# startup script a Group Policy object assigns, which runs e3-system-run.ps1 as SYSTEM before
# anyone signs in. It runs on DC, the lab's domain controller (:57), elevated, with Windows'
# GroupPolicy and ActiveDirectory modules, which a controller holds.
#
#   -Action create  a GPO named CG-Lab-E3-Startup-<Computer>: its Scripts (Startup) entry runs
#                   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File
#                   <ScriptPath> -LabHost <Computer>; "Always wait for the network at computer
#                   startup and logon" (SyncForegroundPolicy = 1), so that the script runs before
#                   the logon screen; applied to that computer alone (Authenticated Users keep
#                   read, the computer gets apply); linked to -LinkTarget, the domain by default.
#                   It writes the script's scripts.ini (UTF-16, as the Group Policy editor does),
#                   adds the scripts extension to gPCMachineExtensionNames and raises the GPO's
#                   version in the directory and in GPT.INI together.
#   -Action remove  removes that GPO and its links, after E3's run on the computer.
#   -Action show    saves the GPO's XML report.
# Each action saves the GPO's XML report as its evidence. The scripts are a computer-startup
# script's files on the endpoint, in C:\CyberGuardSetup, which e3-arm.ps1 places; the endpoint
# then runs gpupdate (e3-arm.ps1 -Trigger gpo). Where this script cannot write the GPO, the Group
# Policy Management editor makes the same entry by hand: Computer Configuration, Policies,
# Windows Settings, Scripts (Startup/Shutdown), Startup, Add: the script name and parameters above.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-dc-gpo.ps1 -LabHost <DC's name>
#     -Action create|remove|show -Computer <the endpoint's name>
#     [-ScriptPath C:\CyberGuardSetup\e3-system-run.ps1] [-LinkTarget <distinguished name>]
#     [-EvidenceRoot C:\cg-evidence] [-DryRun]
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
[CmdletBinding()]
param(
    [string]$LabHost,
    [ValidateSet('create', 'remove', 'show')]
    [string]$Action = 'show',
    [string]$Computer,
    [string]$ScriptPath = 'C:\CyberGuardSetup\e3-system-run.ps1',
    [string]$LinkTarget,
    [string]$EvidenceRoot = 'C:\cg-evidence',
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

Enter-Lab -Experiment 'e3' -Step "gpo-$Action" -LabHost $LabHost -EvidenceRoot $EvidenceRoot -DryRun:$DryRun -Parameters $PSBoundParameters

if ($Computer -notmatch '^[A-Za-z0-9-]{1,15}$') { Exit-Lab -Code 2 -Message '-Computer is the endpoint''s NetBIOS name' }
if ($ScriptPath -match '\s') { Exit-Lab -Code 2 -Message '-ScriptPath holds a space' }
$name = "CG-Lab-E3-Startup-$Computer"
$powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$parameters = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ScriptPath -LabHost $Computer"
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
                Add-LabResult -Name "GPO $name created and linked" -Observed $guid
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
