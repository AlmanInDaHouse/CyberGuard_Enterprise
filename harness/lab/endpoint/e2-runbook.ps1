# E2: the endpoint runbook on V-2019, V-10, V-11 and PE (docs/product/validation-plan.md
# :506-548), for install_ac_016 (SPEC-024 :348), #59's platforms (SPEC-024 :371-374), Open
# questions 4 and 5's readings (install.md :752-789; SPEC-024 :629-668, :2661-2663) and the
# records install_ac_001 and install_ac_004 read on the installed service (:545-548). Each step
# runs the runbook's own blocks, in an elevated Windows PowerShell, on a lab endpoint:
#
#   install    install.md :344-487: the inputs' directory (:367-375), the setup and the anchor
#              copied and checked (:381-394), bootstrap.toml with the token read without echo
#              (:420-443), the setup (:458-462), the bootstrap file removed (:480-482), Burn's
#              lines (:680-688), then `check`. With commandKey in the parameter file, the setup is
#              given the server's command key (install.md, *The server's command key*), and the
#              agent's log is read for the key it took: without it the agent takes no order. Every
#              later run of the setup that installs is given the same key.
#   check      install.md :690-750 and :791-802: the executable's SHA-256, sc.exe's five
#              readings (saved raw; their values read from CIM, the registry and the SDDL), the
#              Application entries, the agent's identity and heartbeat lines, the data directory
#              read as SYSTEM (identity\ SYSTEM's alone; agent.toml and server-ca.pem SYSTEM's,
#              protected, for SYSTEM and Administrators), the ETW session. -Generate also makes
#              one event of each capture class (a process, a TCP connection to -ProbeHost, a
#              failed network logon of an account that does not exist) and writes what to look
#              for on the dashboard's pages, which the operator reads (*Check that the agent
#              reports*, :668).
#   audit      install.md :752-789: auditpol by the two GUIDs, each subcategory's success and
#              failure read apart from auditpol /backup's numeric setting (coverage absent, or
#              unknown on a nonzero exit), the per-user policies counted, the dump, page-file,
#              hibernation and Windows Error Reporting keys, LocalDumps for cg-agent.exe and
#              cg-setup.exe among them.
#   rerun      the setup run again on an enrolled endpoint, without CG_BOOTSTRAP (0, no new
#              enrollment), or with -WithBootstrap (30, before anything changes).
#   upgrade    upgrade.md :225-340, from -OlderVersion to -Version.
#   downgrade  upgrade.md :366-368: -OlderVersion's setup after the upgrade (1638, the agent
#              not stopped).
#   uninstall  install.md :861-903: the default uninstallation, the data kept.
#   reinstall  install_ac_012: the setup without CG_BOOTSTRAP after it, the same agent.
#   purge      install.md :905-926, the agent revoked on the dashboard first (-RevokedOnDashboard).
#   custody    install.md :549-651, on a healthy endpoint: the verb's directory and executable,
#              the service stopped, show, the dry run of the mode show names, the service
#              started again. Never the act.
#   import-probe  copies e2-access-probe.ps1's output (-ProbeFile) into the evidence and records
#              its verdicts: install_ac_001's and install_ac_004's effective access.
#   note       adds the operator's reading (-Text), such as the dashboard's, to the evidence.
#   collect    the endpoint's state (common.ps1's Save-LabState), since -SinceMinutes.
#
# -Older runs install, rerun, reinstall, uninstall or purge with the parameter file's older build in
# place of the newer: so one file, which names both, installs the older for an upgrade that comes
# later (E16's). agentSha256 is the newer's, so with -Older the executable's is not compared.
#
# The failure paths are e2-failure.ps1's. Every step records the machine and the build. The
# values come from the machine's parameter file (README.md, *The parameter file*): inputsDir,
# version, setupSource and setupSha256, anchorSource, server, enrollPort, heartbeatPort,
# fingerprints, commandKey, agentSha256, olderVersion, olderSetupSource and olderSetupSha256, custodyDir,
# cgSetupSource and cgSetupSha256, probeHost and probePort, commit and tree, timeServer; a step
# refuses (2) before its first action when its file lacks one it needs. The install step reads the
# token before its first action, at the runbook's own prompt, without echo, and writes it only
# into bootstrap.toml, which the step removes after the setup; it reaches no argument,
# environment or evidence file, and no Burn or MSI log that holds it is copied into the evidence.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e2-runbook.ps1 -ParameterFile <file>
#     -Step <step> [-Older] [-Generate] [-WithBootstrap] [-RevokedOnDashboard] [-ProbeFile <json>]
#     [-Text <text>] [-SinceMinutes 60] [-Label <label>] [-DryRun]
#
# Roles: V-2019, V-10, V-11, PE, and DC as E13's endpoint.
# Exit codes: 0 done (a reading that differs from the runbook is a result, not a failure),
# 1 failed or the runbook said to stop, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('install', 'check', 'audit', 'rerun', 'upgrade', 'downgrade', 'uninstall', 'reinstall', 'purge', 'custody', 'import-probe', 'note', 'collect')]
    [string]$Step = 'check',
    [switch]$Older,
    [switch]$Generate,
    [switch]$WithBootstrap,
    [switch]$RevokedOnDashboard,
    [string]$ProbeFile,
    [string]$Text,
    [int]$SinceMinutes = 60,
    [string]$Label,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$serverKeys = @('server', 'enrollPort', 'heartbeatPort', 'fingerprints')
$require = switch ($Step) {
    'install' { @('inputsDir', 'version', 'setupSource', 'setupSha256', 'anchorSource', 'commit', 'tree') + $serverKeys }
    'check' { @('commit', 'tree') }
    'rerun' { @('inputsDir', 'version', 'setupSha256', 'commit', 'tree') }
    'reinstall' { @('inputsDir', 'version', 'setupSha256', 'commit', 'tree') }
    'upgrade' { @('inputsDir', 'version', 'setupSource', 'setupSha256', 'olderVersion', 'agentSha256', 'commit', 'tree') }
    'downgrade' { @('inputsDir', 'olderVersion', 'olderSetupSha256') }
    'uninstall' { @('inputsDir', 'version', 'setupSha256') }
    'purge' { @('inputsDir', 'version', 'setupSha256') }
    'custody' { @('custodyDir', 'cgSetupSha256') }
    default { @() }
}
# version is olderVersion there, setupSource olderSetupSource, setupSha256 olderSetupSha256.
if ($Older) { $require = @($require | ForEach-Object { if ($_ -match '^(version|setup)') { 'older' + $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) } else { $_ } }) }
if ($Step -eq 'rerun' -and $WithBootstrap) { $require += $serverKeys }
if ($Step -eq 'check' -and $Generate) { $require += @('probeHost', 'probePort') }
Enter-Lab -Experiment 'e2' -Step $Step -Roles 'V-2019', 'V-10', 'V-11', 'PE', 'DC' -ParameterFile $ParameterFile -Require $require -ReadToken:($Step -eq 'install') -DryRun:$DryRun -Parameters $PSBoundParameters -Usage {
    if ($Step -eq 'purge' -and -not $RevokedOnDashboard) { 'revoke the agent on the dashboard first (agent-identity.md, Revoking an agent), then pass -RevokedOnDashboard' }
    elseif ($Step -eq 'reinstall' -and $WithBootstrap) { 'reinstall runs without a bootstrap file' }
    elseif ($WithBootstrap -and $Step -ne 'rerun') { '-WithBootstrap is the rerun step''s' }
    elseif ($Generate -and $Step -ne 'check') { '-Generate is the check step''s' }
    elseif ($Older -and @('install', 'rerun', 'reinstall', 'uninstall', 'purge') -notcontains $Step) { "-Older is not the $Step step's" }
    elseif ($Step -eq 'import-probe' -and -not ($ProbeFile -and [System.IO.File]::Exists($ProbeFile))) { '-ProbeFile is e2-access-probe.ps1''s access-probe.json' }
    elseif ($Step -eq 'note' -and -not $Text) { '-Text is the operator''s reading' }
}

# The values of the parameter file.
$Dir = Get-LabParam 'inputsDir'
$Version = Get-LabParam 'version'
$OlderVersion = Get-LabParam 'olderVersion'
$SetupSource = Get-LabParam 'setupSource'
$SetupSha256 = Get-LabParam 'setupSha256'
$OlderSetupSource = Get-LabParam 'olderSetupSource'
$OlderSetupSha256 = Get-LabParam 'olderSetupSha256'
$AnchorSource = Get-LabParam 'anchorSource'
$Server = Get-LabParam 'server'
$Fingerprint = Get-LabParam 'fingerprints'
$CommandKey = Get-LabParam 'commandKey'
$AgentSha256 = Get-LabParam 'agentSha256'
$Commit = Get-LabParam 'commit'
$Tree = Get-LabParam 'tree'
$TimeServer = Get-LabParam 'timeServer'
$ProbeHost = Get-LabParam 'probeHost'
$ProbePort = Get-LabParam 'probePort'
$CustodyDir = Get-LabParam 'custodyDir'
$CgSetupSource = Get-LabParam 'cgSetupSource'
$CgSetupSha256 = Get-LabParam 'cgSetupSha256'
if ($Older) {
    $Version = $OlderVersion
    $SetupSource = $OlderSetupSource
    $SetupSha256 = $OlderSetupSha256
    $AgentSha256 = $null
}

function Get-SetupPath {
    param([string]$Of)
    return (Join-Path $Dir "cyberguard-agent-$Of-x64-setup.exe")
}

# The registered setups that are not a hidden component: the bundle's entries.
function Get-VisibleProducts {
    return @(Get-LabInstalledProducts | Where-Object { "$($_['systemComponent'])" -ne '1' })
}

function Invoke-Check {
    param($SinceUtc, [string]$Name = 'check')
    if ($AgentSha256) {
        $actual = $null
        if (-not (Test-LabDry) -and [System.IO.File]::Exists($script:CgAgentExe)) { $actual = Get-LabSha256 -Path $script:CgAgentExe }
        Add-LabResult -Name "$Name installed cg-agent.exe SHA-256 matches SHA256SUMS" -Observed ($actual -eq $AgentSha256.ToUpperInvariant()) -Expected $true -Note "$actual"
    }
    $record = Save-LabServiceRecord -Label $Name
    if ($record) {
        $service = $record.Service
        Add-LabResult -Name "$Name service state" -Observed $service.State -Expected 'Running'
        Add-LabResult -Name "$Name service start mode" -Observed $service.StartMode -Expected 'Auto'
        Add-LabResult -Name "$Name service account" -Observed $service.StartName -Expected 'LocalSystem'
        Add-LabResult -Name "$Name service command line" -Observed $service.PathName -Expected $script:CgServicePath
        $decoded = Get-LabProp $record.FailureActions 'decoded'
        Add-LabResult -Name "$Name failure actions reset period, s" -Observed (Get-LabProp $decoded 'resetPeriodSeconds') -Expected 86400
        Add-LabResult -Name "$Name failure actions (type:delay ms)" -Observed ((@(Get-LabProp $decoded 'actions') | Where-Object { $_ } | ForEach-Object { '{0}:{1}' -f $_.type, $_.delayMs }) -join ',') -Expected '1:60000,1:120000,1:300000'
        Add-LabResult -Name "$Name failure actions flag" -Observed ([int](Get-LabProp $record.FailureActions 'failureActionsOnNonCrashFailures')) -Expected 0
        Add-LabResult -Name "$Name service DACL" -Observed (Get-LabServiceDacl) -Expected $script:CgServiceDacl
    }
    [void](Save-LabEvents -Label $Name -SinceUtc $SinceUtc)
    # The whole log, so that the enrollments are counted since the first.
    $lines = Read-LabAgentLog -SinceUtc $null -Label "agent-log-$Name"
    $enrolled = @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received')
    $ready = Get-LabLast (Select-LabAgentLine -Lines $lines -Message 'agent identity ready')
    $beat = Get-LabLast (Select-LabAgentLine -Lines $lines -Message 'signed heartbeat sent')
    Add-LabResult -Name "$Name enrollment response lines in the log" -Observed $enrolled.Count -Expected 1 -Note 'the log rotates and may have dropped the line (install.md :734)'
    Add-LabResult -Name "$Name enrolled agent_id; latest identity ready agent.id" -Observed ('{0}; {1}' -f (Get-LabField (Get-LabFirst $enrolled) 'agent_id'), (Get-LabField $ready 'agent.id'))
    Add-LabResult -Name "$Name certificate end (expires_at)" -Observed (Get-LabField (Get-LabFirst $enrolled) 'expires_at')
    Add-LabResult -Name "$Name latest signed heartbeat response status" -Observed (Get-LabField $beat 'response_status') -Expected 200 -Note "at $(Format-LabUtc (Get-LabProp $beat 'Time'))"
    $reading = Read-LabIdentity -Label $Name
    Add-LabCustodyResults -Reading $reading -Label $Name
    if ($reading) {
        Add-LabResult -Name "$Name identity.json agent_id equals the log's" -Observed (Test-LabSame (Get-LabProp (Get-LabProp $reading 'identity') 'agent_id') (Get-LabField $ready 'agent.id')) -Expected $true
    }
    if (-not (Test-LabDry)) {
        $etw = Test-LabEtwSession
        foreach ($session in $script:CgSession) {
            Add-LabResult -Name "$Name ETW session $session present (logman exit)" -Observed $etw[$session]['logmanExit'] -Expected 0 -Note "Get-EtwTraceSession: $($etw[$session]['getEtwTraceSession'])"
        }
    }
    if ($Generate) { Invoke-Generators }
}

# One event of each capture class, with the times to find them on the dashboard.
function Invoke-Generators {
    $made = Invoke-LabAction -Describe "make a process launch (cmd.exe /c exit 0), a TCP connection to ${ProbeHost}:$ProbePort and a failed network logon of cg-lab-no-such-user" -Action {
        $record = [ordered]@{}
        $before = [DateTime]::UtcNow
        $process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList '/c', 'exit', '0' -WindowStyle Hidden -Wait -PassThru
        $record.process = [ordered]@{ image = 'cmd.exe'; pid = $process.Id; startUtc = Format-LabUtc $before; exitCode = $process.ExitCode }
        if ($ProbeHost) {
            $client = New-Object System.Net.Sockets.TcpClient
            $at = [DateTime]::UtcNow
            $outcome = 'connected'
            try { $client.Connect($ProbeHost, $ProbePort) } catch { $outcome = $_.Exception.GetType().FullName } finally { $client.Close() }
            $record.network = [ordered]@{ host = $ProbeHost; port = $ProbePort; atUtc = Format-LabUtc $at; outcome = $outcome }
        }
        $at = [DateTime]::UtcNow
        $code = [CgLab.Native]::NetworkLogon('cg-lab-no-such-user', '.', [guid]::NewGuid().ToString('N'))
        $record.logon = [ordered]@{ account = 'cg-lab-no-such-user'; type = 3; atUtc = Format-LabUtc $at; win32 = $code; note = 'event 4625 only where Logon failure auditing is on' }
        $record
    }
    if (-not $made) { return }
    Save-LabJson -Name 'generated' -Object $made
    Add-LabResult -Name 'failed logon generated (Win32 1326 expected)' -Observed $made['logon']['win32'] -Expected 1326
    Save-LabText -Name 'dashboard-check.txt' -Lines @(
        "On the dashboard, for the agent of host $([Environment]::MachineName), find:",
        "- the process start of cmd.exe, pid $($made['process']['pid']), at $($made['process']['startUtc']) (class 1007);",
        $(if ($made.Contains('network')) { "- the connection to ${ProbeHost}:$ProbePort at $($made['network']['atUtc']) (outcome $($made['network']['outcome']));" } else { '- no connection: no -ProbeHost was given;' }),
        "- the failed logon of cg-lab-no-such-user at $($made['logon']['atUtc']), where the audit reading shows Logon failure auditing on.",
        'Record what the page shows with: e2-runbook.ps1 -Step note -Text "<reading>"'
    )
}

function Invoke-Install {
    Save-LabMachine -TimeServer $TimeServer
    [void](Invoke-LabNative -Name 'net-session' -FilePath 'net.exe' -Arguments 'session')
    Initialize-LabInputs -Path $Dir
    $setup = Get-SetupPath $Version
    $anchor = Join-Path $Dir 'server-ca.pem'
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Copy-LabInput -Source $AnchorSource -Destination $anchor
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($setup)
    $bootstrap = Join-Path $Dir 'bootstrap.toml'
    $token = Get-LabEnrollmentToken
    New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath $anchor -Fingerprints $Fingerprint -Token $token
    $since = [DateTime]::UtcNow
    $run = $null
    try {
        $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrap -Secret $token -LogDir $Dir -Label 'setup'
    } finally {
        Remove-LabBootstrap -Path $bootstrap
        $token = $null
    }
    if ($run) { Add-LabResult -Name 'setup exit code' -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex }
    Invoke-Check -SinceUtc $since -Name 'after-install'
    # The runbook goes no further without an installed agent, whatever the readings above say.
    if ($run -and @(0, 3010) -notcontains $run.ExitCode) { Exit-Lab -Code 1 -Message "the runbook stops: the setup ended with $($run.ExitCode), and the agent is not installed" }
    if (-not $CommandKey) { Write-LabLog 'the parameter file has no commandKey: this agent takes no order of the server'; return }
    $taken = Get-LabLast (Select-LabAgentLine -Lines (Read-LabAgentLog -SinceUtc $since -Label 'agent-log-command-key') -Message 'the command key changed')
    Add-LabResult -Name 'the command key the agent took, its id' -Observed (Get-LabField $taken 'to') -Expected (Get-LabCommandKeyId $CommandKey) -Note 'install.md, Check that the agent reports'
}

function Invoke-Audit {
    Save-LabMachine -TimeServer $TimeServer
    $guids = @{ logon = '{0CCE9215-69AE-11D9-BED3-505054503030}'; lockout = '{0CCE9217-69AE-11D9-BED3-505054503030}' }
    [void](Invoke-LabNative -Name 'auditpol-get' -FilePath 'auditpol.exe' -Arguments ('/get /subcategory:"{0},{1}" /r' -f $guids.logon, $guids.lockout))
    $backupPath = 'auditpol-backup.csv'
    if ($script:Lab.Evidence) { $backupPath = Join-Path $script:Lab.Evidence 'auditpol-backup.csv' }
    $backup = Invoke-LabNative -Name 'auditpol-backup' -FilePath 'auditpol.exe' -Arguments "/backup /file:`"$backupPath`""
    $perUser = Invoke-LabNative -Name 'auditpol-list-user' -FilePath 'auditpol.exe' -Arguments '/list /user /v /r'
    if ($backup) {
        $rows = @()
        if ($backup.ExitCode -eq 0 -and [System.IO.File]::Exists($backupPath)) { $rows = @(Get-Content -LiteralPath $backupPath) }
        foreach ($name in 'logon', 'lockout') {
            $guid = $guids[$name]
            $row = Get-LabFirst ($rows | Where-Object { $_.IndexOf($guid, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
            $value = $null
            if ($row) {
                $last = ($row -split ',')[-1].Trim().Trim('"')
                $parsed = 0
                if ([int]::TryParse($last, [ref]$parsed)) { $value = $parsed }
            }
            foreach ($band in @(@('success', 1), @('failure', 2))) {
                $observed = 'unknown'
                if ($backup.ExitCode -eq 0 -and $null -ne $value) {
                    if (($value -band $band[1]) -ne 0) { $observed = 'enabled' } else { $observed = 'absent' }
                } elseif ($backup.ExitCode -eq 0 -and -not $row) {
                    $observed = 'absent (no setting)'
                }
                $events = if ($name -eq 'logon' -and $band[0] -eq 'success') { '4624' } else { '4625' }
                if ($name -eq 'lockout' -and $band[0] -eq 'success') { $events = 'none the agent reads' }
                Add-LabResult -Name "audit $name $($band[0]) ($events)" -Observed $observed -Note "auditpol /backup exit $($backup.ExitCode); setting value $value"
            }
        }
    }
    if ($perUser) {
        $count = 'unknown'
        if ($perUser.ExitCode -eq 0) { $count = @($perUser.Stdout | Where-Object { $_ -match 'S-1-' }).Count }
        Add-LabResult -Name 'accounts with a per-user audit policy' -Observed $count -Note "auditpol exit $($perUser.ExitCode)"
    }
    $queries = @(
        @('crashcontrol', 'query "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /reg:64'),
        @('pagingfiles', 'query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v PagingFiles /reg:64'),
        @('clearpagefile', 'query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v ClearPageFileAtShutdown /reg:64'),
        @('hibernate', 'query "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /reg:64'),
        @('wer', 'query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting" /reg:64'),
        @('wer-consent', 'query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Consent" /reg:64'),
        @('wer-localdumps', 'query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps" /s /reg:64'),
        @('wer-localdumps-cg-agent', 'query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\cg-agent.exe" /s /reg:64'),
        @('wer-localdumps-cg-setup', 'query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\cg-setup.exe" /s /reg:64'),
        @('wer-policy', 'query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting" /s /reg:64'),
        @('wer-system', 'query "HKU\S-1-5-18\Software\Microsoft\Windows\Windows Error Reporting" /s'),
        @('wer-current-user', 'query "HKCU\Software\Microsoft\Windows\Windows Error Reporting" /s')
    )
    foreach ($query in $queries) {
        $run = Invoke-LabNative -Name "reg-$($query[0])" -FilePath 'reg.exe' -Arguments $query[1]
        if ($run) {
            $meaning = switch ($run.ExitCode) { 0 { 'set (read)' } 1 { 'not found or not readable: its saved words say which' } default { 'unknown' } }
            Add-LabResult -Name "dump setting $($query[0])" -Observed $run.ExitCode -Note $meaning
        }
    }
    [void](Invoke-LabNative -Name 'powercfg-a' -FilePath 'powercfg.exe' -Arguments '/a')
}

# The setup run again without input (0, or 30 with -WithBootstrap), on an enrolled endpoint;
# reinstall is the same run after the default uninstallation (install_ac_012).
function Invoke-Rerun {
    param([string]$Name)
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir is not the directory the installation created" }
    $setup = Get-SetupPath $Version
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($setup)
    $known = $null
    if (-not (Test-LabDry)) { $known = Get-LabProp (Get-LabProp (Read-LabIdentity -Label "before-$Name") 'identity') 'agent_id' }
    $since = [DateTime]::UtcNow
    if ($WithBootstrap) {
        $bootstrap = Join-Path $Dir 'bootstrap.toml'
        $dummy = New-LabDummyToken
        New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath (Join-Path $Dir 'server-ca.pem') -Fingerprints $Fingerprint -Token $dummy
        try { $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrap -Secret $dummy -LogDir $Dir -Label $Name } finally { Remove-LabBootstrap -Path $bootstrap }
        if ($run) { Add-LabResult -Name "$Name with a bootstrap file, exit code" -Observed $run.ExitCode -Expected 30 -Note $run.Hex }
    } else {
        $run = Start-LabSetup -Setup $setup -LogDir $Dir -Label $Name
        if ($run) { Add-LabResult -Name "$Name exit code" -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex }
    }
    $lines = Read-LabAgentLog -SinceUtc $since -Label "agent-log-$Name-since"
    Add-LabResult -Name "$Name enrollment response lines since the run" -Observed @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received').Count -Expected 0
    if (-not $WithBootstrap) {
        $ready = Get-LabLast (Select-LabAgentLine -Lines $lines -Message 'agent identity ready')
        Add-LabResult -Name "$Name identity ready agent.id equals the identity before" -Observed (Test-LabSame (Get-LabField $ready 'agent.id') $known) -Expected $true -Note "before $known"
    }
    Invoke-Check -SinceUtc $since -Name "after-$Name"
}

function Invoke-Upgrade {
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir is not the directory the installation created" }
    $older = Get-SetupPath $OlderVersion
    $newer = Get-SetupPath $Version
    if (-not (Test-LabDry)) { Add-LabResult -Name 'the installed version''s setup kept in the directory' -Observed ([System.IO.File]::Exists($older)) -Expected $true }
    Copy-LabInput -Source $SetupSource -Destination $newer -Sha256 $SetupSha256
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($older, $newer)
    Remove-LabBootstrap -Path (Join-Path $Dir 'bootstrap.toml')
    $known = $null
    $productsBefore = $null
    if (-not (Test-LabDry)) {
        $known = Get-LabProp (Get-LabProp (Read-LabIdentity -Label 'before-upgrade') 'identity') 'agent_id'
        $productsBefore = @(Get-VisibleProducts)
        Save-LabJson -Name 'products-before-upgrade' -Object $productsBefore
    }
    $since = [DateTime]::UtcNow
    $run = Start-LabSetup -Setup $newer -LogDir $Dir -Label 'upgrade'
    if ($run) { Add-LabResult -Name 'upgrade exit code' -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex }
    if (Test-LabDry) { Invoke-Check -SinceUtc $since -Name 'after-upgrade'; return }
    $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1000, 1001, 1003 -SinceUtc $since
    $running = Get-LabLast (@($events.events) | Where-Object { $_ -and $_['id'] -eq 1000 })
    Add-LabResult -Name 'latest entry 1000 names the newer version' -Observed ("$(Get-LabProp $running 'message')" -like "*cg-agent $Version*") -Expected $true -Note "$(Get-LabProp $running 'message')"
    Add-LabResult -Name 'entry 1001 or 1003 of the older version''s stop since the upgrade began' -Observed (@(@($events.events) | Where-Object { $_ -and ($_['id'] -eq 1001 -or $_['id'] -eq 1003) }).Count -gt 0) -Expected $true
    $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log-upgrade-since'
    $ready = Get-LabLast (Select-LabAgentLine -Lines $lines -Message 'agent identity ready')
    Add-LabResult -Name 'identity ready since the upgrade, same agent' -Observed (Test-LabSame (Get-LabField $ready 'agent.id') $known) -Expected $true -Note "before $known"
    Add-LabResult -Name 'enrollment response lines since the upgrade' -Observed @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received').Count -Expected 0
    $after = @(Get-VisibleProducts)
    Save-LabJson -Name 'products-after-upgrade' -Object $after
    Add-LabResult -Name 'registered setups after the upgrade (version)' -Observed ((@($after | ForEach-Object { $_['displayVersion'] })) -join ',') -Expected $Version
    Invoke-Check -SinceUtc $since -Name 'after-upgrade'
}

function Invoke-Downgrade {
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir is not the directory the installation created" }
    $older = Get-SetupPath $OlderVersion
    Copy-LabInput -Source $OlderSetupSource -Destination $older -Sha256 $OlderSetupSha256
    $before = $null
    if (-not (Test-LabDry)) { $before = Get-LabService; Save-LabJson -Name 'products-before-downgrade' -Object @(Get-VisibleProducts) }
    $run = Start-LabSetup -Setup $older -LogDir $Dir -Label 'downgrade'
    if (-not $run) { return }
    Add-LabResult -Name 'older setup after the upgrade, exit code' -Observed $run.ExitCode -Expected 1638 -Note $run.Hex
    $after = Get-LabService
    Add-LabResult -Name 'the agent was not stopped (same process, running)' -Observed (($after.ProcessId -eq $before.ProcessId) -and $after.State -eq 'Running') -Expected $true -Note "pid $($before.ProcessId) then $($after.ProcessId)"
    Save-LabJson -Name 'products-after-downgrade' -Object @(Get-VisibleProducts)
}

function Invoke-Uninstall {
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir failed its check; use a new directory (install.md :872)" }
    $setup = Get-SetupPath $Version
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Remove-LabBootstrap -Path (Join-Path $Dir 'bootstrap.toml')
    $since = [DateTime]::UtcNow
    $run = Start-LabSetup -Setup $setup -Action uninstall -LogDir $Dir -Label 'uninstall'
    if (-not $run) { Read-LabIdentity -Label 'after-uninstall' | Out-Null; return }
    Add-LabResult -Name 'default uninstallation exit code' -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex
    $query = Invoke-LabNative -Name 'sc-query' -FilePath 'sc.exe' -Arguments "query $($script:CgService)"
    Add-LabResult -Name 'service removed (sc query exit)' -Observed $query.ExitCode -Expected 1060
    Add-LabResult -Name 'agent executable removed' -Observed ([System.IO.File]::Exists($script:CgAgentExe)) -Expected $false
    Add-LabResult -Name 'C:\ProgramData\CyberGuard kept' -Observed ([System.IO.Directory]::Exists($script:CgData)) -Expected $true
    $reading = Read-LabIdentity -Label 'after-uninstall'
    Add-LabCustodyResults -Reading $reading -Label 'after-uninstall'
    Add-LabResult -Name 'identity kept (identity.json agent_id)' -Observed (Get-LabProp (Get-LabProp $reading 'identity') 'agent_id')
    [void](Save-LabEvents -Label 'uninstall' -SinceUtc $since)
    Add-LabResult -Name 'registered setups after the uninstallation' -Observed @(Get-VisibleProducts).Count -Expected 0
}

function Invoke-Purge {
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir failed its check; use a new directory (install.md :872)" }
    $setup = Get-SetupPath $Version
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Remove-LabBootstrap -Path (Join-Path $Dir 'bootstrap.toml')
    Add-LabNote -Text 'the operator revoked the agent on the dashboard before the purge'
    $before = $null
    if (-not (Test-LabDry)) { $before = Read-LabIdentity -Label 'before-purge' }
    $since = [DateTime]::UtcNow
    $run = Start-LabSetup -Setup $setup -Action uninstall -Purge -LogDir $Dir -Label 'purge'
    if (-not $run) { return }
    Add-LabResult -Name 'purge exit code' -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex
    Add-LabResult -Name 'purge check: C:\ProgramData\CyberGuard exists' -Observed ([System.IO.Directory]::Exists($script:CgData)) -Expected $false
    $query = Invoke-LabNative -Name 'sc-query' -FilePath 'sc.exe' -Arguments "query $($script:CgService)"
    Add-LabResult -Name 'purge check: service (sc query exit)' -Observed $query.ExitCode -Expected 1060
    $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1001, 1002 -SinceUtc $since
    Save-LabJson -Name 'events-purge' -Object $events
    Add-LabResult -Name 'the purged agent (revoked on the dashboard)' -Observed (Get-LabProp (Get-LabProp $before 'identity') 'agent_id')
}

function Invoke-Custody {
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabDry)) {
        Add-LabResult -Name 'service before the reading' -Observed (Get-LabService).State -Expected 'Running' -Note 'a healthy endpoint'
    }
    $exe = Install-LabCustodyVerb -Directory $CustodyDir -Source $CgSetupSource -Sha256 $CgSetupSha256
    [void](Invoke-LabNative -Name 'whoami-user' -FilePath 'whoami.exe' -Arguments '/user')
    Add-LabNote -Text 'install.md :600: the reading runs after a restart, signed in as an administrator other than any that owned what the verb reads; compare the owners show prints with whoami /user'
    [void](Stop-LabService)
    try {
        $show = Invoke-LabCustodyRead -Exe $exe
        $mode = $null
        if ($show -and $show.ModeLine -match '^mode (\S+)') { $mode = $Matches[1] }
        Add-LabResult -Name 'show mode line' -Observed $mode -Note 'a healthy endpoint'
        if ($mode -eq 'in-place' -or $mode -eq 'aside') {
            $room = Get-LabFreeBytes -Drive (Split-Path -Qualifier $CustodyDir)
            Add-LabResult -Name 'free GiB on the verb''s volume' -Observed ([math]::Round($room / 1GB, 1)) -Note 'install.md :624-628: 1 GiB or more'
            $dry = Invoke-LabCustodyRead -Exe $exe -Mode $mode
            if ($dry) { Add-LabResult -Name 'dry run not-repaired, identity or may-hold-identity lines' -Observed @($dry.Flagged | Where-Object { $_ -notmatch '^plan ' }).Count -Expected 0 }
        } elseif (Test-LabDry) {
            [void](Invoke-LabCustodyRead -Exe $exe -Mode 'in-place')
        }
    } finally {
        [void](Start-LabService)
    }
    Add-LabResult -Name 'service after the reading' -Observed $(if (Test-LabDry) { $null } else { (Get-LabService).State }) -Expected 'Running'
}

# e2-access-probe.ps1's output: what an unelevated token could open.
function Invoke-ImportProbe {
    if (Test-LabDry) { Write-LabLog "DRY-RUN: copy $ProbeFile into the evidence and record its verdicts"; return }
    $text = [System.IO.File]::ReadAllText($ProbeFile)
    $probe = ConvertFrom-Json -InputObject $text
    $token = Get-LabProp $probe 'token'
    $who = '{0} ({1}, {2})' -f (Get-LabProp $token 'userName'), (Get-LabProp $token 'userSid'), (Get-LabProp $token 'integrityLevel')
    Write-LabFile -Path (Join-Path $script:Lab.Evidence ('access-probe-{0}.json' -f (Get-LabProp $token 'userSid'))) -Text $text
    foreach ($target in @(Get-LabProp $probe 'targets')) {
        if (-not (Get-LabProp $target 'exists')) { continue }
        $granted = @(Get-LabProp $target 'grantedForbidden')
        Add-LabResult -Name ('{0} {1}: forbidden accesses granted' -f $who, (Get-LabProp $target 'path')) -Observed ($granted -join ',') -Expected '' -Note (Get-LabProp $target 'criterion')
    }
    $service = Get-LabProp $probe 'service'
    if ($service) {
        Add-LabResult -Name "$who service $($script:CgService): forbidden accesses granted" -Observed (@(Get-LabProp $service 'grantedForbidden') -join ',') -Expected '' -Note 'install_ac_001'
    }
}

try {
    $since = [DateTime]::UtcNow.AddMinutes(-$SinceMinutes)
    switch ($Step) {
        'install' { Invoke-Install }
        'check' { Save-LabMachine -TimeServer $TimeServer; Save-LabBuild -Commit $Commit -Tree $Tree -Files @(); Invoke-Check -SinceUtc $since -Name 'check' }
        'audit' { Invoke-Audit }
        'rerun' { Invoke-Rerun -Name 'rerun' }
        'reinstall' { Invoke-Rerun -Name 'reinstall' }
        'upgrade' { Invoke-Upgrade }
        'downgrade' { Invoke-Downgrade }
        'uninstall' { Invoke-Uninstall }
        'purge' { Invoke-Purge }
        'custody' { Invoke-Custody }
        'import-probe' { Invoke-ImportProbe }
        'note' { Add-LabNote -Text $Text }
        'collect' {
            Save-LabMachine -TimeServer $TimeServer
            $name = 'collect'
            if ($Label) { $name = $Label }
            [void](Save-LabState -Label $name -SinceUtc $since)
        }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
