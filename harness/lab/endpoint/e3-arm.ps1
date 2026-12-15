# E3: the first heartbeat within 60 s (install_ac_003; docs/product/validation-plan.md :345-360),
# its preparation on the endpoint. On V-11, V-10 and V-2019 from a clean checkpoint, and on PE as
# its first installation (from which E2 goes on), the setup runs as SYSTEM with no user signed in,
# as a deployment tool runs it (SPEC-024 :2434; install.md :326): by a computer-startup script a
# Group Policy object assigns (-Trigger gpo, the domain members), or by a startup task that runs
# as SYSTEM (-Trigger task, a workgroup PE: the plan's *Licences* :185-187).
#
# It prepares what install.md :338-407 prepares, as an administrator, elevated: the inputs'
# directory, the setup and the anchor checked, bootstrap.toml with the token typed at a prompt.
# It copies e3-system-run.ps1 and common.ps1 into that directory, which SYSTEM and Administrators
# alone can change, and writes e3-armed.json there, which e3-system-run.ps1 reads once at the next
# startup and renames, so that it runs once. Then:
#   -Trigger task  registers the startup task CG-Lab-E3-Startup (SYSTEM, at startup), which
#                  e3-system-run.ps1 removes after its run;
#   -Trigger gpo   expects the GPO that e3-dc-gpo.ps1 made on DC first, runs gpupdate for the
#                  computer and records gpresult's XML, in which that GPO must be applied.
# -Restart restarts the endpoint 30 s later. Nobody signs in to the endpoint until the run's
# evidence folder holds end.json: e3-system-run.ps1 waits -WaitSeconds after the setup before it
# reads the agent. -Disarm removes the task, the armed file and a bootstrap file left.
#
# The token must still be valid at the startup: a token for one use lasts 15 minutes from its
# issue (install.md :316); a token for several uses from the dashboard lasts the hours chosen
# (:318). -BurnLog default runs the setup without -log, so that Burn writes its log where it
# does when started as SYSTEM: V-2019's reading (:353-354; SPEC-024 :2438-2441).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-arm.ps1 -LabHost <name>
#     -Trigger task|gpo -Version 0.9.0 -SetupSource <path> -SetupSha256 <hex>
#     -AnchorSource <server-ca.pem> -Server <agent server name> -Fingerprint sha256:<hex>
#     [-BurnLog explicit|default] [-TimeServer <DC>] [-WaitSeconds 150] [-Commit <sha>]
#     [-Tree <sha>] [-Restart] [-Dir C:\CyberGuardSetup] [-EvidenceRoot C:\cg-evidence] [-DryRun]
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-arm.ps1 -LabHost <name> -Disarm
#
# Then, where the evidence is read: e3-evaluate.ps1.
#
# Exit codes: 0 done, 1 failed or the runbook said to stop, 2 usage, 3 refused.
[CmdletBinding()]
param(
    [string]$LabHost,
    [ValidateSet('task', 'gpo')]
    [string]$Trigger = 'task',
    [string]$Version,
    [string]$SetupSource,
    [string]$SetupSha256,
    [string]$AnchorSource,
    [string]$Server,
    [string[]]$Fingerprint,
    [ValidateSet('explicit', 'default')]
    [string]$BurnLog = 'explicit',
    [string]$TimeServer,
    [int]$WaitSeconds = 150,
    [string]$Commit,
    [string]$Tree,
    [switch]$Restart,
    [switch]$Disarm,
    [string]$Dir = 'C:\CyberGuardSetup',
    [string]$EvidenceRoot = 'C:\cg-evidence',
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$step = 'arm'
if ($Disarm) { $step = 'disarm' }
Enter-Lab -Experiment 'e3' -Step $step -LabHost $LabHost -EvidenceRoot $EvidenceRoot -DryRun:$DryRun -Parameters $PSBoundParameters

$taskName = 'CG-Lab-E3-Startup'
$armed = Join-Path $Dir 'e3-armed.json'
$bootstrap = Join-Path $Dir 'bootstrap.toml'

try {
    if ($Disarm) {
        Invoke-LabAction -Describe "remove the task $taskName, $armed and $bootstrap where they exist" -Action {
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
            foreach ($file in $armed, $bootstrap) { if ([System.IO.File]::Exists($file)) { Remove-Item -LiteralPath $file } }
            Add-LabResult -Name 'disarmed (task, armed file, bootstrap file present)' -Observed ('{0},{1},{2}' -f [bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue), [System.IO.File]::Exists($armed), [System.IO.File]::Exists($bootstrap)) -Expected 'False,False,False'
        }
        Exit-Lab -Code 0
    }

    foreach ($name in 'Version', 'SetupSha256', 'Server', 'Fingerprint') {
        if (-not (Get-Variable -Name $name -ValueOnly)) { Exit-Lab -Code 2 -Message "-$name is required" }
    }
    if ($Version -notmatch '^\d+\.\d+\.\d+$') { Exit-Lab -Code 2 -Message '-Version is X.Y.Z' }
    foreach ($line in $Fingerprint) {
        if ($line -notmatch '^sha256:[0-9a-f]{64}$') { Exit-Lab -Code 2 -Message "-Fingerprint is sha256: and 64 lowercase hexadecimal digits: $line" }
    }

    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabDry)) {
        $service = Get-LabService
        Add-LabResult -Name 'clean endpoint: service, data directory' -Observed ('{0},{1}' -f $service.Exists, [System.IO.Directory]::Exists($script:CgData)) -Expected 'False,False'
        if ($service.Exists -or [System.IO.Directory]::Exists($script:CgData)) { Exit-Lab -Code 1 -Message 'E3 is a fresh installation: revert the clean checkpoint first' }
    }
    Initialize-LabInputs -Path $Dir
    $setup = Join-Path $Dir "cyberguard-agent-$Version-x64-setup.exe"
    $anchor = Join-Path $Dir 'server-ca.pem'
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Copy-LabInput -Source $AnchorSource -Destination $anchor
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($setup)

    # The startup run's own copies, in the directory only SYSTEM and Administrators can change.
    Invoke-LabAction -Describe "copy e3-system-run.ps1 and common.ps1 into $Dir" -Action {
        foreach ($name in 'e3-system-run.ps1', 'common.ps1') {
            $destination = Join-Path $Dir $name
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $destination -Force
            Add-LabResult -Name "copied $name (SHA-256)" -Observed (Get-LabSha256 -Path $destination)
        }
    }

    $token = Read-LabToken
    New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath $anchor -Fingerprints $Fingerprint -Token $token
    $token = $null

    $config = [ordered]@{
        labHost      = [Environment]::MachineName
        trigger      = $Trigger
        setup        = $setup
        bootstrap    = $bootstrap
        burnLog      = $BurnLog
        timeServer   = $TimeServer
        waitSeconds  = $WaitSeconds
        evidenceRoot = $EvidenceRoot
        armedAtUtc   = Format-LabUtc ([DateTime]::UtcNow)
        armEvidence  = $script:Lab.Evidence
    }
    Invoke-LabAction -Describe "write $armed" -Action {
        Write-LabFile -Path $armed -Text (ConvertTo-Json -InputObject $config)
        Save-LabJson -Name 'armed' -Object $config
    }

    $runner = Join-Path $Dir 'e3-system-run.ps1'
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $runner -LabHost $([Environment]::MachineName)"
    if ($EvidenceRoot -ne 'C:\cg-evidence') { $arguments += " -EvidenceRoot $EvidenceRoot" }
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($Trigger -eq 'task') {
        Invoke-LabAction -Describe "register the startup task $taskName as SYSTEM: $powershell $arguments" -Action {
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Exit-Lab -Code 1 -Message "the task $taskName exists: run -Disarm first" }
            $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
            $trigger = New-ScheduledTaskTrigger -AtStartup
            $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
            [void](Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings)
            Add-LabResult -Name "startup task $taskName registered" -Observed ([bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) -Expected $true
        }
    } else {
        Write-LabLog "the GPO's startup script must be: $powershell, with the parameters: $($arguments.Substring(0, $arguments.IndexOf(' -LabHost'))) -LabHost $([Environment]::MachineName) (e3-dc-gpo.ps1 writes them)"
        [void](Invoke-LabNative -Name 'gpupdate' -FilePath 'gpupdate.exe' -Arguments '/target:computer /force' -TimeoutSeconds 600)
        $xml = 'gpresult.xml'
        if ($script:Lab.Evidence) { $xml = Join-Path $script:Lab.Evidence 'gpresult.xml' }
        $result = Invoke-LabNative -Name 'gpresult' -FilePath 'gpresult.exe' -Arguments "/scope computer /x `"$xml`" /f" -TimeoutSeconds 600
        if ($result -and [System.IO.File]::Exists($xml)) {
            $applied = ([System.IO.File]::ReadAllText($xml)).Contains("CG-Lab-E3-Startup-$([Environment]::MachineName)")
            Add-LabResult -Name 'the E3 GPO appears in gpresult''s computer report' -Observed $applied -Expected $true -Note 'gpresult names it as applied or denied: read the XML when in doubt'
        }
    }
    Write-LabLog 'armed: sign out, and sign in to nothing until the run''s evidence folder (C:\cg-evidence\e3\<stamp>-system-run) holds end.json'
    if ($Restart) {
        [void](Invoke-LabNative -Name 'shutdown-restart' -FilePath 'shutdown.exe' -Arguments '/r /t 30 /d p:4:1 /c "cg-lab E3: the setup runs as SYSTEM at the next startup"')
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
