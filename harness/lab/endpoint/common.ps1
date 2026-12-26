# common.ps1: the helpers every script of harness/lab/endpoint/ dot-sources (step 7's validation
# campaign, docs/product/validation-plan.md; its evidence, *The evidence*, and P1.4 to P1.7).
# Dot-sourcing it defines functions and variables and changes nothing. Each script then calls
# Enter-Lab first, which before any action refuses with exit code 2 and one line naming the
# reason (P1.6):
#   - the lab mark C:\cg-lab\lab-host.json is absent, is not a JSON object naming a Windows lab
#     role and a computer name, names another computer than this one or a role the script does
#     not run on, names PE or DC for a run that leaves the endpoint broken on purpose (Enter-Lab
#     -Breaks), or an account other than SYSTEM, Administrators or TrustedInstaller could change
#     it or its folder;
#   - the parameter file (-ParameterFile, P1.5) is absent or unreadable, is another machine's (its
#     computerName or role differs from the mark's), lacks a value the run needs, or holds a value
#     of the wrong form;
#   - the run's usage, its token's elevation, or the evidence root's protection is wrong;
#   - the enrollment token, for the runs that write one, was not typed (read before the first
#     action, at the runbook's own prompt; the one value the parameter file never holds).
# No script acts on a machine outside the lab, the development host included, which has no mark.
#
# Windows PowerShell 5.1. The evidence of a run goes in a folder of its own,
# <evidenceRoot>\<experiment>\<UTC stamp>-<step>\, the kit's Windows layout, which
# ../policy/LabPolicy.Common.ps1 writes too (../README.md, *The evidence*). evidenceRoot is a local
# path with a cg-lab, cglab or cg-evidence folder; made, it is owned by Administrators with a
# protected DACL for SYSTEM and Administrators, and an existing one is used only when no other
# account can change it. The folder is written in UTF-8 without a BOM, every time in UTC:
# parameters.json (the parameter file, kept with the evidence), run.log (each line UTC-stamped),
# results.jsonl (each
# reading against what it was expected to be), cmd\ (each native command's output whole, with its
# exit code), and the JSON records the steps write. A native command's output is saved, never
# parsed: only its exit code is read, with CIM objects, the registry, Get-WinEvent by id and the
# product's own ASCII lines, since Windows' text is localized. -DryRun runs the same checks, then
# prints each action and changes nothing: it writes no evidence and prompts for nothing.
#
# Exit codes of every script: 0 done, 1 failed or the runbook said to stop, 2 refused before the
# first action (the mark, the role, the parameter file, a value, the usage, the token).

Set-StrictMode -Version 2.0

$script:CgMark = 'C:\cg-lab\lab-host.json'
# The lab's Windows roles (validation-plan.md, *Roles*); H3's mark, which names S and H3, is the
# other folders'.
$script:CgRoles = @('V-2019', 'V-10', 'V-11', 'PE', 'DC')
# The roles with no checkpoint to revert (validation-plan.md, *Roles*; P1.6): a run that leaves
# the endpoint broken on purpose (Enter-Lab -Breaks) refuses on them, whatever its Roles, as
# ../policy/'s -Disposable refuses.
$script:CgKeptRoles = @('PE', 'DC')
# SYSTEM, Administrators and TrustedInstaller: the accounts that may change the mark, the evidence
# root and the copies a startup task runs as SYSTEM.
$script:CgTrustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# What every parameter file holds: the machine's names, its edition and build, the evidence folder
# and the clock's source (P1.5).
$script:CgBaseKeys = @('computerName', 'role', 'editionId', 'build', 'evidenceRoot', 'timeServer')
# The keys these scripts read, with the form of each value (lab-params.example.json; the kit's
# list of keys is ../README.md's). A machine's one parameter file may hold other folders' keys
# beside them (../policy/'s, e3-dc-gpo.ps1's e3Members among them, which that script checks with
# Test-LabParameterValue), which this guard neither reads nor checks.
$script:CgParameterKinds = [ordered]@{
    computerName     = 'computer'
    role             = 'role'
    editionId        = 'text'
    build            = 'build'
    evidenceRoot     = 'evidence'
    timeServer       = 'host'
    inputsDir        = 'directory'
    custodyDir       = 'directory'
    server           = 'host'
    enrollPort       = 'port'
    heartbeatPort    = 'port'
    fingerprints     = 'fingerprints'
    anchorSource     = 'file'
    commandKey       = 'commandKey'
    commit           = 'sha1'
    tree             = 'sha1'
    version          = 'version'
    setupSource      = 'file'
    setupSha256      = 'sha256'
    olderVersion     = 'version'
    olderSetupSource = 'file'
    olderSetupSha256 = 'sha256'
    agentSha256      = 'sha256'
    cgSetupSource    = 'file'
    cgSetupSha256    = 'sha256'
    probeHost        = 'host'
    probePort        = 'port'
    otherCaSource    = 'file'
    downloadedSetup  = 'file'
}
$script:CgService = 'CyberGuardAgent'
# The agent's two ETW sessions (SPEC-021, Operational 1), in the order it opens and stops them.
$script:CgSession = @('CGAgent-KernelProcess', 'CGAgent-KernelTrace')
$script:CgData = Join-Path $env:ProgramData 'CyberGuard'
$script:CgAgentDir = Join-Path $script:CgData 'agent'
$script:CgLogDir = Join-Path $script:CgAgentDir 'logs'
$script:CgProgramFiles = $env:ProgramFiles
if ($env:ProgramW6432) { $script:CgProgramFiles = $env:ProgramW6432 }
$script:CgAgentExe = Join-Path $script:CgProgramFiles 'CyberGuard\Agent\cg-agent.exe'
# install.md :369 and :437: the inputs' directory and the bootstrap file, created with these.
$script:CgDirectorySddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$script:CgFileSddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
# install.md :712: the service's command line and the D: part of its security.
$script:CgServicePath = '"C:\Program Files\CyberGuard\Agent\cg-agent.exe" --service --config "C:\ProgramData\CyberGuard\agent\agent.toml"'
$script:CgServiceDacl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)'
# A token for the failure paths refused before any enrollment: the setup requires a non-empty
# token (agent/cg-setup/src/inputs.rs:204-206), and none of these reaches the server.
$script:CgDummyToken = 'cg-lab-not-a-token'
$script:CgUtf8 = New-Object System.Text.UTF8Encoding($false)
$script:CgInvariant = [System.Globalization.CultureInfo]::InvariantCulture
$script:Lab = $null

# ---------------------------------------------------------------------------------------------
# The guard: the mark, the parameter file (P1.5, P1.6)
# ---------------------------------------------------------------------------------------------

# Why an account other than SYSTEM, Administrators or TrustedInstaller could change Path (its
# owner, or an allow entry that applies to it with a right to write, delete, change its DACL or
# take it), or why it cannot be read; $null when none could.
function Get-LabWriterRefusal {
    param([Parameter(Mandatory = $true)][string]$Path)
    # FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
    # DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
    $writeMask = [int64]0x500D0156
    try {
        $item = Get-Item -Force -LiteralPath $Path -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return "$Path is a reparse point" }
        $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
        $acl = $item.GetAccessControl($sections)
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($script:CgTrustedSids -notcontains $owner) { return "$Path is owned by $owner, not by SYSTEM or Administrators" }
        foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            $sid = $rule.IdentityReference.Value
            if ($script:CgTrustedSids -contains $sid) { continue }
            if (([int64]([int]$rule.FileSystemRights) -band $writeMask) -ne 0) { return "$Path gives $sid a right to change it" }
        }
    } catch {
        return "$Path cannot be read ($($_.Exception.GetType().Name))"
    }
    return $null
}

# The role a mark names, of the script's Roles: the mark's role is one of the lab's Windows roles,
# or a list of them (../policy/ reads the same mark); $null when it names none of Roles.
function Get-LabMarkRole {
    param($Mark, [string[]]$Roles)
    foreach ($role in @(Get-LabProp $Mark 'role')) { if (@($Roles) -ccontains $role) { return $role } }
    return $null
}

# Why the mark refuses this machine for a script that runs on Roles, or $null: a JSON object whose
# role is the lab's Windows roles' (one, or a list) and names one of the script's, and whose
# computerName is this machine's. With Breaks, what the run leaves broken on purpose, a mark that
# names PE or DC among its roles also refuses, with that reason, before the script's Roles are
# read.
function Get-LabMarkRefusal {
    param($Mark, [string[]]$Roles, [string]$MachineName = [Environment]::MachineName, [string]$Path = $script:CgMark, [string]$Breaks)
    if ($null -eq $Mark -or $Mark -isnot [System.Management.Automation.PSCustomObject]) { return "the lab mark $Path is not a JSON object" }
    $named = @(Get-LabProp $Mark 'role')
    $name = Get-LabProp $Mark 'computerName'
    $valid = ($null -ne (Get-LabProp $Mark 'role') -and $named.Count -gt 0)
    foreach ($role in $named) { if ($role -isnot [string] -or $script:CgRoles -cnotcontains $role) { $valid = $false } }
    if (-not $valid) { return "the lab mark $Path names no Windows lab role ($($script:CgRoles -join ', ')): '$($named -join ', ')'" }
    if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name)) { return "the lab mark $Path names no computerName" }
    if (-not [string]::Equals($name, $MachineName, [StringComparison]::OrdinalIgnoreCase)) { return "the lab mark $Path names the computer $name, not this one ($MachineName)" }
    $kept = @($named | Where-Object { $script:CgKeptRoles -ccontains $_ })
    if ($Breaks -and $kept.Count -gt 0) { return "the lab mark names $($kept -join ' and '): this run leaves the endpoint broken on purpose ($Breaks) and runs on a disposable virtual machine alone, never on $($script:CgKeptRoles -join ' or ')" }
    if ($null -eq (Get-LabMarkRole -Mark $Mark -Roles $Roles)) { return "the lab mark names the role $($named -join ' and '); this script runs on $(@($Roles) -join ', ') alone" }
    return $null
}

# The mark read: [Refusal; Mark; Role]. Absent, changeable by another account, unreadable or
# refused (Breaks as Get-LabMarkRefusal's).
function Test-LabMark {
    param([string[]]$Roles, [string]$Path = $script:CgMark, [string]$MachineName = [Environment]::MachineName, [string]$Breaks)
    $result = [pscustomobject]@{ Refusal = $null; Mark = $null; Role = $null }
    if (-not [System.IO.File]::Exists($Path)) {
        $result.Refusal = "the lab mark $Path is absent: this is not a marked lab host"
        return $result
    }
    foreach ($guarded in @((Split-Path -Parent $Path), $Path)) {
        $why = Get-LabWriterRefusal -Path $guarded
        if ($why) { $result.Refusal = "the lab mark is not SYSTEM's and Administrators' alone: $why"; return $result }
    }
    $mark = $null
    try { $mark = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Path)) } catch { $mark = $null }
    $result.Refusal = Get-LabMarkRefusal -Mark $mark -Roles $Roles -MachineName $MachineName -Path $Path -Breaks $Breaks
    if (-not $result.Refusal) { $result.Mark = $mark; $result.Role = Get-LabMarkRole -Mark $mark -Roles $Roles }
    return $result
}

# Whether one value has the form its kind asks; a file that the run needs must exist.
function Test-LabParameterValue {
    param([string]$Kind, $Value, [switch]$MustExist)
    $hostPattern = '^(([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\d{1,3}(\.\d{1,3}){3})$'
    switch ($Kind) {
        'computer' { return ($Value -is [string] -and $Value -match '^[A-Za-z0-9-]{1,15}$') }
        'role' { return ($Value -is [string] -and $script:CgRoles -ccontains $Value) }
        'text' { return ($Value -is [string] -and -not [string]::IsNullOrWhiteSpace($Value)) }
        'build' { return ("$Value" -match '^\d{4,6}$') }
        'directory' { return ($Value -is [string] -and $Value -match '^[A-Za-z]:\\[^\s"*?<>|:]+$') }
        # The kit's rule for an evidence root (../README.md, *The evidence*; P1.6): a local path of
        # letters, digits, '.', '_' and '-', with no '.' or '..' folder, one of whose folders
        # begins with cg-lab, cglab or cg-evidence, so that no value puts the evidence in a system
        # folder; ../policy/LabPolicy.Common.ps1 and ../detection-sim/simulate.ps1 check it alike.
        'evidence' {
            if ($Value -isnot [string] -or $Value -notmatch '^[A-Za-z]:(\\[A-Za-z0-9._-]+)+\\?$') { return $false }
            $wrapped = '\' + $Value.TrimEnd('\') + '\'
            return ($wrapped -notmatch '\\\.\.?\\' -and $wrapped -match '\\(cg-lab|cglab|cg-evidence)[A-Za-z0-9._-]*\\')
        }
        'host' { return ($Value -is [string] -and $Value -match $hostPattern) }
        'port' { return (($Value -is [int] -or $Value -is [long]) -and $Value -ge 1 -and $Value -le 65535) }
        'fingerprints' {
            $all = @($Value)
            if ($null -eq $Value -or $all.Count -eq 0) { return $false }
            foreach ($line in $all) { if ($line -isnot [string] -or $line -cnotmatch '^sha256:[0-9a-f]{64}$') { return $false } }
            return $true
        }
        # The server's public command key, 32 bytes in base64url without padding, as command-key.js
        # prints it (install.md, *Record the command key*).
        'commandKey' { return ($Value -is [string] -and $Value -cmatch '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$') }
        'file' {
            if ($Value -isnot [string] -or $Value -notmatch '^([A-Za-z]:\\|\\\\)[^"*?<>|]+$') { return $false }
            if ($MustExist) { return [System.IO.File]::Exists($Value) }
            return $true
        }
        'sha1' { return ($Value -is [string] -and $Value -cmatch '^[0-9a-f]{40}$') }
        'sha256' { return ($Value -is [string] -and $Value -match '^[0-9A-Fa-f]{64}$') }
        'version' { return ($Value -is [string] -and $Value -match '^\d+\.\d+\.\d+$') }
        'computers' {
            $all = @($Value)
            if ($null -eq $Value -or $all.Count -eq 0) { return $false }
            foreach ($name in $all) { if ($name -isnot [string] -or $name -notmatch '^[A-Za-z0-9-]{1,15}$') { return $false } }
            return $true
        }
    }
    return $false
}

# Why the parameter file refuses this run, or $null: a JSON object naming this machine and the
# mark's role (MarkRole), each key the run requires present, and every value of a key these
# scripts read of its form (a file the run needs, present).
function Get-LabParameterRefusal {
    param($Parameters, [string]$MarkRole, [string]$MachineName = [Environment]::MachineName, [string[]]$Require = @(), [string]$Path = 'the parameter file')
    if ($null -eq $Parameters -or $Parameters -isnot [System.Management.Automation.PSCustomObject]) { return "$Path is not a JSON object" }
    # An empty name is no key: a script whose switch gives an empty list passes $null here.
    $Require = @($Require | Where-Object { $_ })
    $names = @($Parameters.PSObject.Properties | ForEach-Object { $_.Name })
    $name = Get-LabProp $Parameters 'computerName'
    $role = Get-LabProp $Parameters 'role'
    if (-not [string]::Equals("$name", $MachineName, [StringComparison]::OrdinalIgnoreCase) -or "$role" -cne $MarkRole) {
        return "$Path is another machine's: it names $name ($role), and this machine is $MachineName ($MarkRole)"
    }
    foreach ($key in @($Require)) {
        if ($names -cnotcontains $key -or $null -eq (Get-LabProp $Parameters $key)) { return "$Path lacks $key, which this run needs" }
    }
    foreach ($key in $names) {
        if (@($script:CgParameterKinds.Keys) -cnotcontains $key) { continue }
        $value = Get-LabProp $Parameters $key
        $kind = $script:CgParameterKinds[$key]
        if (-not (Test-LabParameterValue -Kind $kind -Value $value -MustExist:(@($Require) -ccontains $key))) {
            $shown = (@($value) | ForEach-Object { "$_" }) -join ', '
            if ($kind -eq 'file' -and @($Require) -ccontains $key) { return "$Path's $key is not an absolute path of an existing file: '$shown'" }
            return "$Path's $key is not a value of the form $kind`: '$shown'"
        }
    }
    return $null
}

# The parameter file read: [Refusal; Value; Path].
function Read-LabParameterFile {
    param([string]$Path)
    $result = [pscustomobject]@{ Refusal = $null; Value = $null; Path = $null }
    if ([string]::IsNullOrWhiteSpace($Path)) { $result.Refusal = 'no -ParameterFile: give this machine''s parameter file'; return $result }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $result.Path = $full
    if (-not [System.IO.File]::Exists($full)) { $result.Refusal = "the parameter file $full is absent"; return $result }
    try {
        $result.Value = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($full))
    } catch {
        $result.Refusal = "the parameter file $full is not JSON"
    }
    return $result
}

# Refuses before the first action: exit code 2 and one line naming the reason (P1.6).
function Stop-LabRefused {
    param([string]$Name, [string]$Reason)
    $line = ('{0}: refused: {1}' -f $Name, $Reason) -replace '[\r\n]+', ' '
    [Console]::Error.WriteLine($line)
    exit 2
}

# The mark, then the parameter file and the values the run needs (Require, beside the base keys);
# refuses (2) on the first that fails. Changes nothing. Returns [Mark; Params; ParameterFile].
# Breaks, what the run leaves broken on purpose, refuses PE and DC (Get-LabMarkRefusal).
function Assert-LabHost {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string[]]$Roles, [string]$ParameterFile, [string[]]$Require = @(), [string]$Breaks)
    $mark = Test-LabMark -Roles $Roles -Breaks $Breaks
    if ($mark.Refusal) { Stop-LabRefused -Name $Name -Reason $mark.Refusal }
    $file = Read-LabParameterFile -Path $ParameterFile
    if ($file.Refusal) { Stop-LabRefused -Name $Name -Reason $file.Refusal }
    $why = Get-LabParameterRefusal -Parameters $file.Value -MarkRole $mark.Role -Require (@($script:CgBaseKeys) + @($Require)) -Path "the parameter file $($file.Path)"
    if ($why) { Stop-LabRefused -Name $Name -Reason $why }
    return [pscustomobject]@{ Mark = $mark.Mark; Role = $mark.Role; Params = $file.Value; ParameterFile = $file.Path }
}

# A value of the run's parameter file, or $null; fingerprints and e3Members always as an array.
function Get-LabParam {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ($null -eq $script:Lab) { return $null }
    $value = Get-LabProp $script:Lab.Params $Name
    if ($null -ne $value -and ($Name -eq 'fingerprints' -or $Name -eq 'e3Members')) { return , ([string[]]@($value)) }
    return $value
}

function Initialize-LabNative {
    if ('CgLab.Native' -as [type]) { return }
    $source = @'
using System;
using System.Runtime.InteropServices;

namespace CgLab
{
    public static class Native
    {
        static readonly IntPtr Invalid = new IntPtr(-1);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        // Opens the path with the access asked, sharing everything, without following a reparse
        // point and a directory included, then closes it: 0 when granted, else the Win32 error
        // (5 denied; 32, a sharing conflict, comes after the access check, which passed).
        public static int TryOpen(string path, uint access)
        {
            IntPtr handle = CreateFileW(path, access, 7, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
            if (handle == Invalid) { return Marshal.GetLastWin32Error(); }
            CloseHandle(handle);
            return 0;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CloseServiceHandle(IntPtr handle);

        // 0 when the service opens with the access asked, else OpenServiceW's Win32 error, or
        // 100000 plus OpenSCManagerW's.
        public static int TryOpenService(string name, uint access)
        {
            IntPtr manager = OpenSCManagerW(null, null, 1);
            if (manager == IntPtr.Zero) { return 100000 + Marshal.GetLastWin32Error(); }
            try
            {
                IntPtr service = OpenServiceW(manager, name, access);
                if (service == IntPtr.Zero) { return Marshal.GetLastWin32Error(); }
                CloseServiceHandle(service);
                return 0;
            }
            finally { CloseServiceHandle(manager); }
        }

        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr buffer, int length, out int returned);
        [DllImport("advapi32.dll")]
        static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
        [DllImport("advapi32.dll")]
        static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);

        // The process token's mandatory level: 4096 low, 8192 medium, 12288 high, 16384 system;
        // -1 when it cannot be read.
        public static int IntegrityRid()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 8, out token)) { return -1; }
            try
            {
                int length;
                GetTokenInformation(token, 25, IntPtr.Zero, 0, out length);
                if (length <= 0) { return -1; }
                IntPtr buffer = Marshal.AllocHGlobal(length);
                try
                {
                    if (!GetTokenInformation(token, 25, buffer, length, out length)) { return -1; }
                    IntPtr sid = Marshal.ReadIntPtr(buffer);
                    int count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
                    return Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseHandle(token); }
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct TokenPrivileges { public int Count; public long Luid; public int Attributes; }
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges state, int length, IntPtr previous, IntPtr returned);

        // Enables a privilege the process token holds: 0 enabled, else the Win32 error (1300:
        // the token does not hold it).
        public static int EnablePrivilege(string name)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) { return Marshal.GetLastWin32Error(); }
            try
            {
                TokenPrivileges state = new TokenPrivileges();
                state.Count = 1;
                state.Attributes = 2;
                if (!LookupPrivilegeValueW(null, name, out state.Luid)) { return Marshal.GetLastWin32Error(); }
                if (!AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero)) { return Marshal.GetLastWin32Error(); }
                return Marshal.GetLastWin32Error();
            }
            finally { CloseHandle(token); }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("ntdll.dll")]
        static extern int NtSuspendProcess(IntPtr process);
        [DllImport("ntdll.dll")]
        static extern int NtResumeProcess(IntPtr process);

        // Suspends (or resumes) every thread of a process: 0 done; a positive value is
        // OpenProcess's Win32 error, a negative one the call's status.
        public static int SuspendProcess(int pid, bool resume)
        {
            IntPtr process = OpenProcess(0x0800, false, pid);
            if (process == IntPtr.Zero) { return Marshal.GetLastWin32Error(); }
            try { return resume ? NtResumeProcess(process) : NtSuspendProcess(process); }
            finally { CloseHandle(process); }
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LogonUserW(string user, string domain, string password, int type, int provider, out IntPtr token);

        // A network logon (type 3): 0 if it succeeded, else its Win32 error.
        public static int NetworkLogon(string user, string domain, string password)
        {
            IntPtr token;
            if (LogonUserW(user, domain, password, 3, 0, out token)) { CloseHandle(token); return 0; }
            return Marshal.GetLastWin32Error();
        }

        [DllImport("kernel32.dll")]
        static extern uint SetThreadExecutionState(uint flags);

        // Keeps the computer from going to sleep by itself for as long as the calling thread lives
        // (ES_CONTINUOUS, ES_SYSTEM_REQUIRED): nothing is left to put back. False when refused.
        public static bool KeepAwake() { return SetThreadExecutionState(0x80000001) != 0; }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern uint ControlTraceW(ulong handle, string name, IntPtr properties, uint control);

        // What Windows counts of an ETW session since it was opened, by EVENT_TRACE_CONTROL_QUERY,
        // which changes nothing: the call's Win32 code (0 read, 4201 no such session), EventsLost,
        // RealTimeBuffersLost, LogBuffersLost and BuffersWritten. The offsets are those of a 64-bit
        // EVENT_TRACE_PROPERTIES, 120 bytes, with room for the session's and the file's names.
        public static uint[] QueryTrace(string name)
        {
            const int size = 120 + 2 * 2048;
            uint[] read = new uint[5];
            if (IntPtr.Size != 8) { read[0] = 50; return read; }
            IntPtr properties = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(new byte[size], 0, properties, size);
                Marshal.WriteInt32(properties, 0, size);
                Marshal.WriteInt32(properties, 112, 120 + 2048);
                Marshal.WriteInt32(properties, 116, 120);
                read[0] = ControlTraceW(0, name, properties, 0);
                if (read[0] != 0) { return read; }
                read[1] = (uint)Marshal.ReadInt32(properties, 88);
                read[2] = (uint)Marshal.ReadInt32(properties, 100);
                read[3] = (uint)Marshal.ReadInt32(properties, 96);
                read[4] = (uint)Marshal.ReadInt32(properties, 92);
                return read;
            }
            finally { Marshal.FreeHGlobal(properties); }
        }
    }
}
'@
    Add-Type -TypeDefinition $source -Language CSharp
}

# The process token: its user, its mandatory level, whether it is SYSTEM or an elevated
# administrator (Administrators enabled, not deny-only).
function Get-LabToken {
    Initialize-LabNative
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    $rid = [CgLab.Native]::IntegrityRid()
    $level = switch ($rid) { 4096 { 'low' } 8192 { 'medium' } 12288 { 'high' } 16384 { 'system' } default { "rid $rid" } }
    $isSystem = ($identity.User.Value -eq 'S-1-5-18')
    $isAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    [pscustomobject]@{
        UserSid         = $identity.User.Value
        UserName        = $identity.Name
        IntegrityLevel  = $level
        IsSystem        = $isSystem
        IsElevatedAdmin = ($isAdmin -and ($rid -ge 12288))
        GroupSids       = @($identity.Groups | ForEach-Object { $_.Value })
    }
}

# Before the first action: the guard (Assert-LabHost; -Breaks, what a step leaves broken on
# purpose, refuses it on PE and DC with that reason, so a script that breaks the endpoint in some
# steps alone passes it for those, its Roles chosen per step), the run's usage (-Usage, given the
# parameters, returns a reason or nothing; it runs inside this function, so a name of its
# parameters, $Step among them, is this function's there, and $script:Step the script's), the
# token's elevation, the evidence root's protection
# and, with -ReadToken, the enrollment token at the runbook's prompt (install.md's bootstrap
# block); each refuses with 2. Then the run's evidence folder, which keeps the parameter file.
function Enter-Lab {
    param(
        [Parameter(Mandatory = $true)][string]$Experiment,
        [Parameter(Mandatory = $true)][string]$Step,
        [Parameter(Mandatory = $true)][string[]]$Roles,
        [string]$ParameterFile,
        [string[]]$Require = @(),
        [string]$Breaks,
        [scriptblock]$Usage,
        [switch]$DryRun,
        [switch]$AllowUnelevated,
        [switch]$RequireSystem,
        [switch]$UserRoot,
        [switch]$ReadToken,
        [System.Collections.IDictionary]$Parameters
    )
    $name = "$Experiment $Step"
    $checked = Assert-LabHost -Name $name -Roles $Roles -ParameterFile $ParameterFile -Require $Require -Breaks $Breaks
    if ($Usage) {
        $why = & $Usage $checked.Params
        if ($why) { Stop-LabRefused -Name $name -Reason "$why" }
    }
    $token = Get-LabToken
    if ($RequireSystem -and -not $token.IsSystem) {
        Stop-LabRefused -Name $name -Reason "it runs as SYSTEM alone, not as $($token.UserName)"
    }
    if (-not $DryRun -and -not $AllowUnelevated -and -not ($token.IsElevatedAdmin -or $token.IsSystem)) {
        Stop-LabRefused -Name $name -Reason "not elevated (mandatory level $($token.IntegrityLevel)); open Windows PowerShell with Run as administrator"
    }
    $root = Get-LabProp $checked.Params 'evidenceRoot'
    if ($UserRoot) { $root = Join-Path $env:TEMP 'cg-evidence' }
    if (-not $DryRun -and -not $UserRoot -and [System.IO.Directory]::Exists($root)) {
        $why = Get-LabWriterRefusal -Path $root
        if ($why) { Stop-LabRefused -Name $name -Reason "the evidence root is not SYSTEM's and Administrators' alone: $why" }
    }
    $enrollment = $null
    if ($ReadToken -and -not $DryRun) {
        $enrollment = Read-Host -AsSecureString -Prompt 'Enrollment token'
        $why = Get-LabTokenRefusal $enrollment
        if ($why) { Stop-LabRefused -Name $name -Reason $why }
        $enrollment.MakeReadOnly()
    }
    $start = [DateTime]::UtcNow
    $evidence = $null
    if (-not $DryRun) {
        if ($UserRoot) {
            [void][System.IO.Directory]::CreateDirectory($root)
        } else {
            New-LabEvidenceRoot -Path $root -Token $token
            # Read again once made: CreateDirectory returns a folder another account placed at
            # that name first without applying the DACL, and such a root is refused, not used.
            $why = Get-LabWriterRefusal -Path $root
            if ($why) { Stop-LabRefused -Name $name -Reason "the evidence root is not SYSTEM's and Administrators' alone: $why" }
        }
        $evidence = Join-Path $root (Join-Path $Experiment ('{0}-{1}' -f $start.ToString('yyyyMMddTHHmmssZ'), $Step))
        if ([System.IO.Directory]::Exists($evidence)) { $evidence = '{0}-{1}' -f $evidence, $PID }
        [void][System.IO.Directory]::CreateDirectory($evidence)
    }
    $script:Lab = [pscustomobject]@{
        Experiment    = $Experiment
        Step          = $Step
        DryRun        = [bool]$DryRun
        Evidence      = $evidence
        EvidenceRoot  = $root
        StartUtc      = $start
        Seq           = 0
        Token         = $token
        Machine       = [Environment]::MachineName
        Role          = $checked.Role
        Params        = $checked.Params
        ParameterFile = $checked.ParameterFile
        Enrollment    = $enrollment
        Pending       = @{}
        Unwritten     = @{}
    }
    if ($DryRun) {
        Write-LabLog "DRY-RUN of $Experiment $Step on $($script:Lab.Machine) ($($script:Lab.Role)), parameters $($checked.ParameterFile): nothing below is done"
        if (-not ($token.IsElevatedAdmin -or $token.IsSystem) -and -not $AllowUnelevated) {
            Write-LabLog 'DRY-RUN: the real run needs an elevated Windows PowerShell'
        }
        if ($ReadToken) { Write-LabLog 'DRY-RUN: the real run reads the enrollment token first, without echo, at the prompt Enrollment token' }
        return
    }
    Write-LabLog "$Experiment $Step on $($script:Lab.Machine) ($($script:Lab.Role)) as $($token.UserName) ($($token.IntegrityLevel)); evidence $evidence"
    Copy-Item -LiteralPath $checked.ParameterFile -Destination (Join-Path $evidence 'parameters.json')
    $shown = [ordered]@{}
    if ($Parameters) {
        foreach ($key in $Parameters.Keys) { $shown[$key] = ConvertTo-LabPlain $Parameters[$key] }
    }
    Save-LabJson -Name 'run' -Object ([ordered]@{
            experiment          = $Experiment
            step                = $Step
            machine             = $script:Lab.Machine
            role                = $script:Lab.Role
            startUtc            = Format-LabUtc $start
            user                = $token.UserName
            userSid             = $token.UserSid
            integrityLevel      = $token.IntegrityLevel
            powershell          = $PSVersionTable.PSVersion.ToString()
            script              = $MyInvocation.PSCommandPath
            parameterFile       = $checked.ParameterFile
            parameterFileSha256 = Get-LabSha256 -Path $checked.ParameterFile
            arguments           = $shown
        })
}

# Why what was typed is no enrollment token, or ''. The server's has 43 characters (32 random bytes in
# base64url, services/api/src/fleet/tokens.ts). Ctrl+V at the prompt of a console without echo can type
# one character alone, and the setup then ends with 24 (S126).
function Get-LabTokenRefusal {
    param([System.Security.SecureString]$Typed)
    if ($null -eq $Typed -or $Typed.Length -eq 0) { return 'no enrollment token was typed' }
    if ($Typed.Length -ne 43) { return "what was typed has $($Typed.Length) characters and an enrollment token has 43: paste it with the right mouse button, not with Ctrl+V" }
    return ''
}

# The enrollment token Enter-Lab read before the first action (-ReadToken); $null in a dry run.
function Get-LabEnrollmentToken {
    if (Test-LabDry) { Write-LabLog 'DRY-RUN: the enrollment token read at the start'; return $null }
    return $script:Lab.Enrollment
}

function ConvertTo-LabPlain {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Security.SecureString]) { return '<secure string, not recorded>' }
    if ($Value -is [System.Management.Automation.SwitchParameter]) { return [bool]$Value }
    if ($Value -is [array]) { return @($Value | ForEach-Object { "$_" }) }
    return "$Value"
}

# The evidence root, created as the runbook creates the inputs' directory (install.md :367-373):
# owned by Administrators (by SYSTEM when SYSTEM creates it), a protected DACL for both. An
# existing one is used only when SYSTEM and Administrators alone can change it (Enter-Lab).
function New-LabEvidenceRoot {
    param([string]$Path, $Token)
    if ([System.IO.Directory]::Exists($Path)) { return }
    $sddl = $script:CgDirectorySddl
    if ($Token -and $Token.IsSystem) { $sddl = 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' }
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($sddl)
    [void][System.IO.Directory]::CreateDirectory($Path, $security)
}

function Exit-Lab {
    param([int]$Code = 0, [string]$Message)
    if ($Message) { Write-LabLog $Message }
    if ($script:Lab -and $script:Lab.Evidence) {
        Write-LabLog "exit $Code"
        Save-LabJson -Name 'end' -Object ([ordered]@{ endUtc = Format-LabUtc ([DateTime]::UtcNow); exitCode = $Code })
        Sync-LabPending
        $left = @($script:Lab.Pending.Keys | Where-Object { $script:Lab.Pending[$_] }) + @($script:Lab.Unwritten.Keys)
        if ($left.Count -gt 0) { Write-Host "(evidence not written, the volume full: $($left -join ', '))" }
    }
    exit $Code
}

function Test-LabDry {
    return ($null -ne $script:Lab -and $script:Lab.DryRun)
}

# ---------------------------------------------------------------------------------------------
# Logging and records
# ---------------------------------------------------------------------------------------------

function Format-LabUtc {
    param($Time)
    if ($null -eq $Time) { return $null }
    if ($Time -is [DateTimeOffset]) { $Time = $Time.UtcDateTime } else { $Time = ([DateTime]$Time).ToUniversalTime() }
    return $Time.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', $script:CgInvariant)
}

# An ISO 8601 time (with Z or an offset) as a UTC DateTime, or $null.
function ConvertFrom-LabUtc {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $parsed = [DateTimeOffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ([DateTimeOffset]::TryParse($Text, $script:CgInvariant, $styles, [ref]$parsed)) { return $parsed.UtcDateTime }
    return $null
}

function ConvertTo-LabHex {
    param([int]$Code)
    return ('0x{0:x}' -f [BitConverter]::ToUInt32([BitConverter]::GetBytes($Code), 0))
}

function Get-LabProp {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Add-LabText {
    param([string]$Path, [string]$Text)
    $pending = $script:Lab.Pending
    if (-not $pending.ContainsKey($Path)) { $pending[$Path] = '' }
    $pending[$Path] = $pending[$Path] + $Text
    try {
        [System.IO.File]::AppendAllText($Path, $pending[$Path], $script:CgUtf8)
        $pending[$Path] = ''
    } catch {
        # A full volume (E6's log-fill, E8's low disk): kept in memory, written by the next write.
        Write-Host "(evidence write deferred: $($_.Exception.Message))"
    }
}

function Write-LabLog {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Message)
    $line = '{0} {1}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $script:CgInvariant), $Message
    Write-Host $line
    if ($script:Lab -and $script:Lab.Evidence) {
        Add-LabText -Path (Join-Path $script:Lab.Evidence 'run.log') -Text ($line + "`r`n")
    }
}

function Save-LabJson {
    param([Parameter(Mandatory = $true)][string]$Name, $Object, [switch]$Durable)
    if (-not ($script:Lab -and $script:Lab.Evidence)) { return }
    $path = Join-Path $script:Lab.Evidence ($Name + '.json')
    [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    $text = ConvertTo-Json -InputObject $Object -Depth 8
    Write-LabFile -Path $path -Text $text -Durable:$Durable
}

function Save-LabText {
    param([Parameter(Mandatory = $true)][string]$Name, [string[]]$Lines)
    if (-not ($script:Lab -and $script:Lab.Evidence)) { return }
    $path = Join-Path $script:Lab.Evidence $Name
    [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    Write-LabFile -Path $path -Text (($Lines -join "`r`n") + "`r`n")
}

# Writes a file; -Durable writes through to the disk, for evidence a power cut follows (E8). A
# write that fails (E6's log-fill and E8's low disk fill the volume) is kept in memory and written
# by Sync-LabPending once there is room, or named at the exit.
function Write-LabFile {
    param([string]$Path, [string]$Text, [switch]$Durable)
    try {
        if ($Durable) {
            $bytes = $script:CgUtf8.GetBytes($Text)
            $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read, 4096, [System.IO.FileOptions]::WriteThrough)
            try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Close() }
        } else {
            [System.IO.File]::WriteAllText($Path, $Text, $script:CgUtf8)
        }
        if ($script:Lab -and $script:Lab.Unwritten.ContainsKey($Path)) { $script:Lab.Unwritten.Remove($Path) }
    } catch {
        Write-Host "(evidence file $Path not written yet: $($_.Exception.Message))"
        if ($script:Lab) { $script:Lab.Unwritten[$Path] = @($Text, [bool]$Durable) }
    }
}

# Writes what a full volume kept in memory: the lines of run.log, results.jsonl and notes.txt,
# and the files Write-LabFile could not write.
function Sync-LabPending {
    if (-not ($script:Lab -and $script:Lab.Evidence)) { return }
    foreach ($path in @($script:Lab.Pending.Keys)) {
        if ($script:Lab.Pending[$path]) { Add-LabText -Path $path -Text '' }
    }
    foreach ($path in @($script:Lab.Unwritten.Keys)) {
        $entry = $script:Lab.Unwritten[$path]
        Write-LabFile -Path $path -Text $entry[0] -Durable:$entry[1]
    }
}

# One reading against what it was expected to be, in results.jsonl and run.log.
function Add-LabResult {
    param([Parameter(Mandatory = $true)][string]$Name, $Observed, [object[]]$Expected, [string]$Note)
    $hasExpected = $PSBoundParameters.ContainsKey('Expected')
    if (Test-LabDry) {
        $text = "DRY-RUN: record $Name"
        if ($hasExpected) { $text += ', expected ' + (@($Expected | ForEach-Object { "$_" }) -join ' or ') }
        Write-LabLog $text
        return
    }
    $match = $null
    if ($hasExpected) { $match = (@($Expected | ForEach-Object { "$_" }) -contains "$Observed") }
    $record = [ordered]@{
        atUtc    = Format-LabUtc ([DateTime]::UtcNow)
        name     = $Name
        observed = ConvertTo-LabPlain $Observed
        expected = if ($hasExpected) { @($Expected | ForEach-Object { "$_" }) } else { $null }
        match    = $match
        note     = $Note
    }
    $line = "result $Name`: observed '$(ConvertTo-LabPlain $Observed)'"
    if ($hasExpected) { $line += "; expected '$(@($Expected) -join ''' or ''')'; match $match" }
    if ($Note) { $line += "; $Note" }
    Write-LabLog $line
    if ($script:Lab.Evidence) {
        Add-LabText -Path (Join-Path $script:Lab.Evidence 'results.jsonl') -Text ((ConvertTo-Json -InputObject $record -Compress -Depth 4) + "`r`n")
    }
}

# Every reading written under a folder since a time, those of before a restart among them. A line that
# cannot be read is a reading that is not as expected: this fails over none.
function Get-LabReadingsSince {
    param([string]$Folder, [string]$SinceUtc)
    $since = ConvertFrom-LabUtc $SinceUtc
    foreach ($file in [System.IO.Directory]::GetFiles($Folder, 'results.jsonl', 'AllDirectories')) {
        if ([System.IO.File]::GetLastWriteTimeUtc($file) -lt $since) { continue }
        foreach ($raw in [System.IO.File]::ReadAllLines($file)) {
            try { $reading = ConvertFrom-Json -InputObject $raw } catch { $reading = [pscustomobject]@{ atUtc = $SinceUtc; name = "a line of $file"; observed = 'not readable'; match = $false } }
            if ((ConvertFrom-LabUtc $reading.atUtc) -ge $since) { $reading }
        }
    }
}

function Add-LabNote {
    param([string]$Text)
    Write-LabLog "note: $Text"
    if ($script:Lab.Evidence) {
        Add-LabText -Path (Join-Path $script:Lab.Evidence 'notes.txt') -Text (('{0} {1}' -f (Format-LabUtc ([DateTime]::UtcNow)), $Text) + "`r`n")
    }
}

# ---------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------

# Runs the action, or under -DryRun prints it and returns nothing.
function Invoke-LabAction {
    param([Parameter(Mandatory = $true)][string]$Describe, [Parameter(Mandatory = $true)][scriptblock]$Action)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: $Describe"
        return
    }
    Write-LabLog "do: $Describe"
    & $Action
}

# A native command: its output saved whole under cmd\, its exit code returned with it.
function Invoke-LabNative {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$Arguments = '',
        [int]$TimeoutSeconds = 300
    )
    $shown = ('{0} {1}' -f $FilePath, $Arguments).Trim()
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: run $shown"
        return $null
    }
    $script:Lab.Seq = $script:Lab.Seq + 1
    $folder = Join-Path $script:Lab.Evidence 'cmd'
    [void][System.IO.Directory]::CreateDirectory($folder)
    $base = Join-Path $folder ('{0:d3}-{1}' -f $script:Lab.Seq, $Name)
    $start = [DateTime]::UtcNow
    $splat = @{
        FilePath               = $FilePath
        NoNewWindow            = $true
        PassThru               = $true
        RedirectStandardOutput = "$base.out.txt"
        RedirectStandardError  = "$base.err.txt"
    }
    if ($Arguments) { $splat.ArgumentList = $Arguments }
    $code = $null
    $timedOut = $false
    try {
        $process = Start-Process @splat
        $null = $process.Handle
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $timedOut = $true
            try { $process.Kill() } catch { }
        }
        $process.WaitForExit()
        $code = $process.ExitCode
    } catch {
        Write-LabLog "could not run $shown`: $($_.Exception.Message)"
    }
    $end = [DateTime]::UtcNow
    $stdout = @()
    $stderr = @()
    if (Test-Path -LiteralPath "$base.out.txt") { $stdout = @(Get-Content -LiteralPath "$base.out.txt") }
    if (Test-Path -LiteralPath "$base.err.txt") { $stderr = @(Get-Content -LiteralPath "$base.err.txt") }
    Write-LabFile -Path "$base.meta.json" -Text (ConvertTo-Json -InputObject ([ordered]@{
                command  = $shown
                startUtc = Format-LabUtc $start
                endUtc   = Format-LabUtc $end
                exitCode = $code
                timedOut = $timedOut
            }))
    Write-LabLog ("ran {0}: exit {1}{2}" -f $shown, $code, $(if ($timedOut) { ' (timed out, killed)' } else { '' }))
    [pscustomobject]@{
        Name     = $Name
        ExitCode = $code
        TimedOut = $timedOut
        StartUtc = $start
        EndUtc   = $end
        Stdout   = $stdout
        Stderr   = $stderr
        Base     = $base
    }
}

# Polls the condition every IntervalSeconds until it returns true or the time runs out; returns
# the seconds it took, or $null at the timeout. -Sample is called at each poll for its record.
function Wait-LabCondition {
    param(
        [Parameter(Mandatory = $true)][string]$Describe,
        [Parameter(Mandatory = $true)][scriptblock]$Condition,
        [int]$TimeoutSeconds = 120,
        [double]$IntervalSeconds = 1
    )
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: wait up to $TimeoutSeconds s until $Describe"
        return $null
    }
    $start = [DateTime]::UtcNow
    while ($true) {
        if (& $Condition) {
            $elapsed = ([DateTime]::UtcNow - $start).TotalSeconds
            Write-LabLog ("waited {0:n1} s until {1}" -f $elapsed, $Describe)
            return $elapsed
        }
        if (([DateTime]::UtcNow - $start).TotalSeconds -ge $TimeoutSeconds) {
            Write-LabLog "timed out after $TimeoutSeconds s waiting until $Describe"
            return $null
        }
        Start-Sleep -Milliseconds ([int]($IntervalSeconds * 1000))
    }
}

# ---------------------------------------------------------------------------------------------
# The machine, the build, the clock
# ---------------------------------------------------------------------------------------------

function Get-LabMachineRecord {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $defender = $null
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $defender = [ordered]@{
            amProductVersion          = Get-LabProp $mp 'AMProductVersion'
            amEngineVersion           = Get-LabProp $mp 'AMEngineVersion'
            signatureVersion          = Get-LabProp $mp 'AntivirusSignatureVersion'
            realTimeProtectionEnabled = Get-LabProp $mp 'RealTimeProtectionEnabled'
            isTamperProtected         = Get-LabProp $mp 'IsTamperProtected'
            amRunningMode             = Get-LabProp $mp 'AMRunningMode'
        }
    } catch {
        $defender = [ordered]@{ error = $_.Exception.GetType().FullName }
    }
    $zone = [TimeZoneInfo]::Local
    [ordered]@{
        computerName      = [Environment]::MachineName
        domain            = $cs.Domain
        partOfDomain      = $cs.PartOfDomain
        productName       = Get-LabProp $cv 'ProductName'
        editionId         = Get-LabProp $cv 'EditionID'
        installationType  = Get-LabProp $cv 'InstallationType'
        displayVersion    = Get-LabProp $cv 'DisplayVersion'
        releaseId         = Get-LabProp $cv 'ReleaseId'
        currentBuild      = Get-LabProp $cv 'CurrentBuild'
        ubr               = Get-LabProp $cv 'UBR'
        osCaption         = $os.Caption
        osVersion         = $os.Version
        osSku             = $os.OperatingSystemSKU
        osArchitecture    = $os.OSArchitecture
        lastBootUtc       = Format-LabUtc $os.LastBootUpTime
        logicalProcessors = $cs.NumberOfLogicalProcessors
        memoryBytes       = $cs.TotalPhysicalMemory
        timeZone          = $zone.Id
        utcOffsetMinutes  = $zone.GetUtcOffset([DateTime]::UtcNow).TotalMinutes
        defender          = $defender
        token             = $script:Lab.Token
        recordedUtc       = Format-LabUtc ([DateTime]::UtcNow)
    }
}

# The plan's machine record (:456-457): edition, build and UBR, Defender, elevation (whoami
# /groups, saved raw beside the token's own reading) and the clock's source (w32tm, saved raw),
# with an SNTP reading of the offset to -TimeServer when one is given.
function Save-LabMachine {
    param([string]$TimeServer)
    if (Test-LabDry) {
        Write-LabLog 'DRY-RUN: record the machine (CIM, the registry, Defender), whoami /groups, w32tm /query /source and /status'
        if ($TimeServer) { Write-LabLog "DRY-RUN: read the clock's offset to $TimeServer by SNTP" }
        return
    }
    $record = Get-LabMachineRecord
    Save-LabJson -Name 'machine' -Object $record
    Add-LabResult -Name 'edition and build, against the parameter file (its preparation checks)' -Observed ('{0} {1}' -f $record.editionId, $record.currentBuild) -Expected ('{0} {1}' -f (Get-LabParam 'editionId'), (Get-LabParam 'build'))
    [void](Invoke-LabNative -Name 'whoami-groups' -FilePath 'whoami.exe' -Arguments '/groups')
    [void](Invoke-LabNative -Name 'w32tm-source' -FilePath 'w32tm.exe' -Arguments '/query /source')
    [void](Invoke-LabNative -Name 'w32tm-status' -FilePath 'w32tm.exe' -Arguments '/query /status')
    if ($TimeServer) {
        $offset = Measure-LabNtpOffset -Server $TimeServer
        Save-LabJson -Name 'clock-offset' -Object $offset
        Add-LabResult -Name 'clock offset to the time server, ms' -Observed (Get-LabProp $offset 'offsetMs') -Note "server $TimeServer; delay $(Get-LabProp $offset 'delayMs') ms"
    }
}

function Get-LabFileRecord {
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return [ordered]@{ path = $Path; exists = $false } }
    $item = Get-Item -Force -LiteralPath $Path
    [ordered]@{
        path           = $Path
        exists         = $true
        length         = $item.Length
        sha256         = Get-LabSha256 -Path $Path
        fileVersion    = $item.VersionInfo.FileVersion
        productVersion = $item.VersionInfo.ProductVersion
        lastWriteUtc   = Format-LabUtc $item.LastWriteTimeUtc
    }
}

# SHA-256 of a file read with every sharing mode, so that a file the agent holds stays usable.
function Get-LabSha256 {
    param([string]$Path)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return (($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('X2') }) -join '')
    } finally { $stream.Close() }
}

# The build under test (:420-427, :454-455): the commit and tree, and the files' SHA-256.
function Save-LabBuild {
    param([string]$Commit, [string]$Tree, [string[]]$Files)
    foreach ($pair in @(@('commit', $Commit), @('tree', $Tree))) {
        if ($pair[1] -and $pair[1] -notmatch '^[0-9a-f]{40}$') { Exit-Lab -Code 1 -Message "the $($pair[0]) is not a full SHA" }
    }
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: record the build: commit $Commit, tree $Tree, the SHA-256 of $($Files -join ', ') and of the installed cg-agent.exe"
        return
    }
    $records = @()
    foreach ($file in @($Files) + @($script:CgAgentExe)) {
        if ($file) { $records += , (Get-LabFileRecord -Path $file) }
    }
    Save-LabJson -Name 'build' -Object ([ordered]@{ commit = $Commit; tree = $Tree; files = $records })
}

function ConvertFrom-LabNtpTime {
    param([byte[]]$Bytes, [int]$Offset)
    [uint64]$seconds = 0
    [uint64]$fraction = 0
    for ($i = 0; $i -lt 4; $i++) {
        $seconds = ($seconds -shl 8) -bor [uint64]$Bytes[$Offset + $i]
        $fraction = ($fraction -shl 8) -bor [uint64]$Bytes[$Offset + 4 + $i]
    }
    $ticks = [int64]($seconds * 10000000) + [int64](($fraction * 10000000) -shr 32)
    return (New-Object DateTime(1900, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddTicks($ticks)
}

# The offset of this clock to an NTP server (an SNTP client of its own, so that no localized
# output is parsed): offset = ((T2 - T1) + (T3 - T4)) / 2, positive when this clock is behind;
# the sample of least round-trip delay is the reading.
function Measure-LabNtpOffset {
    param([Parameter(Mandatory = $true)][string]$Server, [int]$Samples = 4)
    $readings = @()
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 2000
        $udp.Connect($Server, 123)
        for ($i = 0; $i -lt $Samples; $i++) {
            try {
                $request = New-Object byte[] 48
                $request[0] = 0x1B
                $t1 = [DateTime]::UtcNow
                [void]$udp.Send($request, 48)
                $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $answer = $udp.Receive([ref]$remote)
                $t4 = [DateTime]::UtcNow
                if ($answer.Length -lt 48) { continue }
                $t2 = ConvertFrom-LabNtpTime -Bytes $answer -Offset 32
                $t3 = ConvertFrom-LabNtpTime -Bytes $answer -Offset 40
                $readings += , [ordered]@{
                    offsetMs = [math]::Round((($t2 - $t1).TotalMilliseconds + ($t3 - $t4).TotalMilliseconds) / 2, 3)
                    delayMs  = [math]::Round(($t4 - $t1).TotalMilliseconds - ($t3 - $t2).TotalMilliseconds, 3)
                    stratum  = [int]$answer[1]
                    atUtc    = Format-LabUtc $t4
                }
            } catch {
                $readings += , [ordered]@{ error = $_.Exception.GetType().FullName }
            }
            Start-Sleep -Milliseconds 250
        }
    } catch {
        return [ordered]@{ server = $Server; error = $_.Exception.Message; samples = $readings }
    } finally { $udp.Close() }
    $good = @($readings | Where-Object { $_.Contains('delayMs') } | Sort-Object { $_['delayMs'] })
    if ($good.Count -eq 0) { return [ordered]@{ server = $Server; error = 'no answer'; samples = $readings } }
    return [ordered]@{ server = $Server; offsetMs = $good[0]['offsetMs']; delayMs = $good[0]['delayMs']; samples = $readings }
}

# ---------------------------------------------------------------------------------------------
# The service, its failure actions, its ETW session, the interactive sessions
# ---------------------------------------------------------------------------------------------

function Get-LabService {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($script:CgService)'" -ErrorAction SilentlyContinue
    if (-not $service) {
        return [pscustomobject]@{ Exists = $false; State = $null; ProcessId = 0; ExitCode = $null; ServiceSpecificExitCode = $null; StartMode = $null; StartName = $null; PathName = $null; AtUtc = Format-LabUtc ([DateTime]::UtcNow) }
    }
    [pscustomobject]@{
        Exists                  = $true
        State                   = $service.State
        ProcessId               = [int]$service.ProcessId
        ExitCode                = [int]$service.ExitCode
        ServiceSpecificExitCode = [int]$service.ServiceSpecificExitCode
        StartMode               = $service.StartMode
        StartName               = $service.StartName
        PathName                = $service.PathName
        AtUtc                   = Format-LabUtc ([DateTime]::UtcNow)
    }
}

# SERVICE_FAILURE_ACTIONS as the registry stores it: the reset period, three 32-bit fields, the
# count, then a (type, delay in ms) pair per action, type 1 a restart.
function ConvertFrom-LabFailureActions {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 20) { return $null }
    $count = [BitConverter]::ToUInt32($Bytes, 12)
    $actions = @()
    for ($i = 0; $i -lt $count; $i++) {
        $offset = 20 + 8 * $i
        if ($offset + 8 -gt $Bytes.Length) { break }
        $actions += , [ordered]@{ type = [BitConverter]::ToUInt32($Bytes, $offset); delayMs = [BitConverter]::ToUInt32($Bytes, $offset + 4) }
    }
    return [ordered]@{ resetPeriodSeconds = [BitConverter]::ToUInt32($Bytes, 0); actions = $actions }
}

function Get-LabFailureActions {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($script:CgService)"
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    $values = Get-ItemProperty -LiteralPath $key
    $raw = Get-LabProp $values 'FailureActions'
    $decoded = $null
    if ($raw) { $decoded = ConvertFrom-LabFailureActions -Bytes ([byte[]]$raw) }
    [ordered]@{
        decoded                          = $decoded
        raw                              = if ($raw) { (([byte[]]$raw) | ForEach-Object { $_.ToString('x2') }) -join '' } else { $null }
        failureActionsOnNonCrashFailures = Get-LabProp $values 'FailureActionsOnNonCrashFailures'
    }
}

# The agent's ETW sessions, each under its name: Get-EtwTraceSession where Windows has it, and
# logman's exit code (0 when the session exists).
function Test-LabEtwSession {
    $sessions = [ordered]@{}
    foreach ($name in $script:CgSession) {
        $cmdlet = $null
        if (Get-Command -Name Get-EtwTraceSession -ErrorAction SilentlyContinue) {
            $cmdlet = [bool](Get-EtwTraceSession -Name $name -ErrorAction SilentlyContinue)
        }
        $logman = Invoke-LabNative -Name "logman-$name" -FilePath 'logman.exe' -Arguments "query $name -ets"
        $sessions[$name] = [ordered]@{ getEtwTraceSession = $cmdlet; logmanExit = if ($logman) { $logman.ExitCode } else { $null } }
    }
    $sessions
}

# Who is signed in: the console user (CIM), explorer.exe processes and their owners' SIDs, and
# `query user`'s exit code (1 when no session exists); its text is saved, not read.
function Get-LabSessionState {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $owners = @()
    foreach ($explorer in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'")) {
        try { $owners += (Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid).Sid } catch { $owners += 'unread' }
    }
    $query = Invoke-LabNative -Name 'query-user' -FilePath 'query.exe' -Arguments 'user'
    [ordered]@{
        consoleUser       = $cs.UserName
        explorerOwnerSids = $owners
        queryUserExit     = if ($query) { $query.ExitCode } else { $null }
        atUtc             = Format-LabUtc ([DateTime]::UtcNow)
    }
}

function Get-LabInstalledProducts {
    $found = @()
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $root) {
            $values = Get-ItemProperty -LiteralPath $key.PSPath
            $name = Get-LabProp $values 'DisplayName'
            if ($name -and $name -like 'CyberGuard*') {
                $found += , [ordered]@{
                    key             = $key.PSChildName
                    displayName     = $name
                    displayVersion  = Get-LabProp $values 'DisplayVersion'
                    systemComponent = Get-LabProp $values 'SystemComponent'
                    bundleVersion   = Get-LabProp $values 'BundleVersion'
                    bundleCachePath = Get-LabProp $values 'BundleCachePath'
                }
            }
        }
    }
    return $found
}

# Why the agent installed is not Version, or $null: a run whose setup is Version's needs that one,
# since a setup uninstalls its own version alone. The bundle and its MSI are registered each.
function Get-LabVersionRefusal {
    param([Parameter(Mandatory = $true)][string]$Version)
    $installed = @(Get-LabInstalledProducts | ForEach-Object { $_['displayVersion'] } | Select-Object -Unique)
    if ($installed.Count -eq 1 -and $installed[0] -eq $Version) { return $null }
    return "this step needs the agent $Version installed, and this computer has '$($installed -join ', ')'"
}

function Get-LabFreeBytes {
    param([string]$Drive = $env:SystemDrive)
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$Drive'"
    return [int64]$disk.FreeSpace
}

# ---------------------------------------------------------------------------------------------
# Events and the agent's log
# ---------------------------------------------------------------------------------------------

function Get-LabEvents {
    param([Parameter(Mandatory = $true)][string]$LogName, [string]$ProviderName, [int[]]$Id, $SinceUtc, [int]$Max = 500)
    $filter = @{ LogName = $LogName }
    if ($ProviderName) { $filter.ProviderName = $ProviderName }
    if ($Id) { $filter.Id = $Id }
    if ($SinceUtc) { $filter.StartTime = ([DateTime]$SinceUtc).ToLocalTime() }
    $failure = $null
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop)
    } catch {
        # NoMatchingEventsFound among them: an id, not Windows' localized text.
        $failure = $_.FullyQualifiedErrorId
    }
    $records = @()
    foreach ($entry in ($events | Sort-Object { $_.TimeCreated })) {
        $message = $null
        try { $message = $entry.Message } catch { }
        $records += , [ordered]@{
            timeUtc    = Format-LabUtc $entry.TimeCreated
            id         = $entry.Id
            provider   = $entry.ProviderName
            recordId   = $entry.RecordId
            properties = @($entry.Properties | ForEach-Object { "$($_.Value)" })
            message    = $message
        }
    }
    return [ordered]@{ filter = "$LogName $ProviderName $($Id -join ',')"; error = $failure; events = $records }
}

# The events every experiment reads: the agent's 1000 to 1003; Windows Installer's; the service
# control manager's crashes, restarts and changes; the shutdowns, starts, resumes and power
# losses; the network's connections and disconnections, whose WLAN entries name the network.
function Save-LabEvents {
    param([string]$Label, $SinceUtc)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: save the Application, System and network entries since $(Format-LabUtc $SinceUtc)"
        return
    }
    $sets = [ordered]@{
        agent     = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1000, 1001, 1002, 1003 -SinceUtc $SinceUtc
        installer = Get-LabEvents -LogName 'Application' -ProviderName 'MsiInstaller' -Id 1033, 1034, 1040, 1042, 11707, 11708, 11724, 11725 -SinceUtc $SinceUtc
        scm       = Get-LabEvents -LogName 'System' -ProviderName 'Service Control Manager' -Id 7000, 7009, 7022, 7023, 7024, 7031, 7034, 7036, 7040, 7045 -SinceUtc $SinceUtc
        shutdown  = Get-LabEvents -LogName 'System' -ProviderName 'User32' -Id 1074 -SinceUtc $SinceUtc
        eventLog  = Get-LabEvents -LogName 'System' -ProviderName 'EventLog' -Id 6005, 6006, 6008 -SinceUtc $SinceUtc
        power     = Get-LabEvents -LogName 'System' -ProviderName 'Microsoft-Windows-Kernel-Power' -Id 41, 42, 107, 109 -SinceUtc $SinceUtc
        network   = Get-LabEvents -LogName 'Microsoft-Windows-NetworkProfile/Operational' -ProviderName 'Microsoft-Windows-NetworkProfile' -Id 10000, 10001 -SinceUtc $SinceUtc
        wlan      = Get-LabEvents -LogName 'Microsoft-Windows-WLAN-AutoConfig/Operational' -ProviderName 'Microsoft-Windows-WLAN-AutoConfig' -Id 8001, 8003 -SinceUtc $SinceUtc
    }
    Save-LabJson -Name "events-$Label" -Object $sets
    return $sets
}

# Reads a file whole with every sharing mode and closes it at once: a reader that holds
# agent.jsonl open stops its rotation (install.md :740).
function Read-LabSharedBytes {
    param([string]$Path)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $buffer = New-Object byte[] $stream.Length
        $read = 0
        while ($read -lt $buffer.Length) {
            $n = $stream.Read($buffer, $read, $buffer.Length - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        if ($read -eq 0) { return , (New-Object byte[] 0) }
        if ($read -lt $buffer.Length) { $buffer = [byte[]]$buffer[0..($read - 1)] }
        return , $buffer
    } finally { $stream.Close() }
}

# One line of the agent's log (tracing's JSON: timestamp, level, fields.message, target) as an
# object; $null for a line that is not one.
function ConvertFrom-LabAgentLine {
    param([string]$Line, [string]$File)
    if (-not $Line.StartsWith('{')) { return $null }
    try { $object = ConvertFrom-Json -InputObject $Line } catch { return $null }
    $fields = Get-LabProp $object 'fields'
    [pscustomobject]@{
        Time    = ConvertFrom-LabUtc (Get-LabProp $object 'timestamp')
        Level   = Get-LabProp $object 'level'
        Message = Get-LabProp $fields 'message'
        Fields  = $fields
        File    = $File
        Raw     = $Line
    }
}

# The agent's log lines from SinceUtc on, oldest first, across agent.5.jsonl to agent.jsonl;
# saved raw as <Label>.jsonl in the evidence.
function Read-LabAgentLog {
    param($SinceUtc, [string]$Label = 'agent-log', [string]$Directory = $script:CgLogDir)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: copy the agent's log lines since $(Format-LabUtc $SinceUtc), opening and closing each file"
        return @()
    }
    $lines = New-Object System.Collections.Generic.List[object]
    $since = $null
    if ($SinceUtc) { $since = ([DateTime]$SinceUtc).ToUniversalTime() }
    foreach ($name in 'agent.5.jsonl', 'agent.4.jsonl', 'agent.3.jsonl', 'agent.2.jsonl', 'agent.1.jsonl', 'agent.jsonl') {
        $path = Join-Path $Directory $name
        if (-not [System.IO.File]::Exists($path)) { continue }
        try { $bytes = Read-LabSharedBytes -Path $path } catch { Write-LabLog "could not read $path`: $($_.Exception.Message)"; continue }
        foreach ($raw in ($script:CgUtf8.GetString($bytes) -split "`n")) {
            $text = $raw.TrimEnd("`r")
            if (-not $text) { continue }
            if ($since) {
                $stamp = [regex]::Match($text, '"timestamp":"([^"]+)"')
                if (-not $stamp.Success) { continue }
                $time = ConvertFrom-LabUtc $stamp.Groups[1].Value
                if ($null -eq $time -or $time -lt $since) { continue }
            }
            $line = ConvertFrom-LabAgentLine -Line $text -File $name
            if ($line) { $lines.Add($line) }
        }
    }
    if ($script:Lab.Evidence) {
        Write-LabFile -Path (Join-Path $script:Lab.Evidence "$Label.jsonl") -Text ((@($lines | ForEach-Object { $_.Raw }) -join "`r`n") + "`r`n")
    }
    Write-LabLog "agent log: $($lines.Count) lines since $(Format-LabUtc $since) saved as $Label.jsonl"
    return , $lines.ToArray()
}

function Select-LabAgentLine {
    param($Lines, [Parameter(Mandatory = $true)][string]$Message)
    return @(@($Lines) | Where-Object { $_ -and $_.Message -eq $Message })
}

# A field of an agent log line (its `fields`), or $null.
function Get-LabField {
    param($Line, [Parameter(Mandatory = $true)][string]$Name)
    return (Get-LabProp (Get-LabProp $Line 'Fields') $Name)
}

function Get-LabFirst {
    param($Items)
    $all = @($Items | Where-Object { $null -ne $_ })
    if ($all.Count -gt 0) { return $all[0] }
    return $null
}

function Get-LabLast {
    param($Items)
    $all = @($Items | Where-Object { $null -ne $_ })
    if ($all.Count -gt 0) { return $all[$all.Count - 1] }
    return $null
}

# Whether two readings are there and equal: two readings that both failed are not "kept".
function Test-LabSame {
    param($Left, $Right)
    return ("$Left" -ne '' -and "$Left" -ceq "$Right")
}

# ---------------------------------------------------------------------------------------------
# The data directory, read as SYSTEM
# ---------------------------------------------------------------------------------------------

# Run as SYSTEM, it records the owner, DACL, attributes and entries of the product's directories
# and files (identity\ is SYSTEM's alone, which an administrator cannot read), the SHA-256 of
# cert.pem and identity.json, identity.json's public fields, and key.dat's length and DACL alone:
# it never reads key.dat, and opens nothing for writing.
$script:CgIdentityReader = @'
param([string]$Out)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{ readAtUtc = [DateTime]::UtcNow.ToString('o'); user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; items = @(); identity = $null; error = $null }
function Get-Sha256Shared([string]$Path) {
    $stream = New-Object System.IO.FileStream($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try { $sha = [System.Security.Cryptography.SHA256]::Create(); return (($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('X2') }) -join '') } finally { $stream.Close() }
}
try {
    $root = Join-Path $env:ProgramData 'CyberGuard'
    $agent = Join-Path $root 'agent'
    $identity = Join-Path $agent 'identity'
    $paths = @($root, $agent, $identity, (Join-Path $agent 'logs'))
    foreach ($name in 'agent.toml', 'server-ca.pem', 'agent.toml.setup', 'server-ca.pem.setup', 'setup-attempt.json', 'agent.toml.hygiene-tmp') { $paths += (Join-Path $agent $name) }
    foreach ($name in 'cert.pem', 'key.dat', 'identity.json', 'cert.pem.next', 'key.dat.next', 'identity.json.next') { $paths += (Join-Path $identity $name) }
    foreach ($path in $paths) {
        $item = [ordered]@{ path = $path; exists = $false }
        if (Test-Path -LiteralPath $path) {
            $info = Get-Item -Force -LiteralPath $path
            $item.exists = $true
            $item.attributes = "$($info.Attributes)"
            try { $item.sddl = $info.GetAccessControl('Owner, Access').GetSecurityDescriptorSddlForm('Owner, Access') } catch { $item.sddl = 'unread: ' + $_.Exception.GetType().FullName }
            if ($info.PSIsContainer) {
                if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $item.children = @(Get-ChildItem -Force -LiteralPath $path | ForEach-Object { '{0} [{1}]' -f $_.Name, $_.Attributes })
                }
            } else {
                $item.length = $info.Length
                if ($info.Name -eq 'cert.pem' -or $info.Name -eq 'identity.json') { $item.sha256 = Get-Sha256Shared $path }
            }
        }
        $result.items += , $item
    }
    $json = Join-Path $identity 'identity.json'
    if (Test-Path -LiteralPath $json) {
        $stream = New-Object System.IO.FileStream($json, 'Open', 'Read', 'ReadWrite, Delete')
        try { $reader = New-Object System.IO.StreamReader($stream); $parsed = ConvertFrom-Json -InputObject $reader.ReadToEnd() } finally { $stream.Close() }
        $result.identity = [ordered]@{ agent_id = $parsed.agent_id; agent_pubkey_fingerprint = $parsed.agent_pubkey_fingerprint; issued_at = $parsed.issued_at; expires_at = $parsed.expires_at }
    }
} catch {
    $result.error = $_.Exception.GetType().FullName + ': ' + $_.Exception.Message
}
[IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $result -Depth 6), (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($Out + '.done', 'done')
'@

# Runs a script as SYSTEM through a one-off scheduled task, from the evidence folder (SYSTEM and
# Administrators alone can change it), waits for its output and removes the task. Returns the
# output's JSON, or $null.
function Invoke-LabAsSystem {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$ScriptText, [int]$TimeoutSeconds = 180)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: run $Name as SYSTEM through a one-off scheduled task, then remove the task"
        return $null
    }
    $folder = Join-Path $script:Lab.Evidence 'system'
    [void][System.IO.Directory]::CreateDirectory($folder)
    $ps1 = Join-Path $folder "$Name.ps1"
    $out = Join-Path $folder "$Name.json"
    Write-LabFile -Path $ps1 -Text $ScriptText
    if ($script:Lab.Token.IsSystem) {
        & ([scriptblock]::Create($ScriptText)) -Out $out
    } else {
        $task = 'CG-Lab-AsSystem-' + [guid]::NewGuid().ToString('N')
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ps1`" -Out `"$out`""
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
        Write-LabLog "as SYSTEM: task $task runs $ps1"
        [void](Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings)
        try {
            Start-ScheduledTask -TaskName $task
            [void](Wait-LabCondition -Describe "$Name as SYSTEM wrote its output" -TimeoutSeconds $TimeoutSeconds -Condition { [System.IO.File]::Exists("$out.done") })
        } finally {
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
            Write-LabLog "as SYSTEM: task $task removed"
        }
    }
    if (-not [System.IO.File]::Exists($out)) { Write-LabLog "as SYSTEM: $Name wrote nothing"; return $null }
    return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($out)))
}

function Read-LabIdentity {
    param([string]$Label = 'identity')
    $reading = Invoke-LabAsSystem -Name "identity-$Label" -ScriptText $script:CgIdentityReader
    if ($reading) {
        $id = Get-LabProp $reading 'identity'
        Write-LabLog ("identity ({0}): agent_id {1}, key fingerprint {2}" -f $Label, (Get-LabProp $id 'agent_id'), (Get-LabProp $id 'agent_pubkey_fingerprint'))
    }
    return $reading
}

# The trustees of an SDDL's D: part, one per ACE.
function Get-LabSddlTrustees {
    param([string]$Sddl)
    if (-not $Sddl) { return @() }
    $dacl = $Sddl
    $index = $Sddl.IndexOf('D:')
    if ($index -ge 0) { $dacl = $Sddl.Substring($index) }
    $end = $dacl.IndexOf('S:')
    if ($end -gt 0) { $dacl = $dacl.Substring(0, $end) }
    return @([regex]::Matches($dacl, '\(([^)]*)\)') | ForEach-Object { ($_.Groups[1].Value -split ';')[-1] })
}

function Get-LabSddlOwner {
    param([string]$Sddl)
    $match = [regex]::Match("$Sddl", '^O:([^:]+?)(G:|D:|S:|$)')
    if ($match.Success) { return $match.Groups[1].Value }
    return $null
}

# Records install_ac_001/003/004/006's custody readings from a SYSTEM reading: identity\ and its
# files owned by SYSTEM and open to SYSTEM alone; agent.toml and server-ca.pem owned by SYSTEM,
# protected, open to SYSTEM and Administrators alone.
function Add-LabCustodyResults {
    param($Reading, [string]$Label)
    if ($null -eq $Reading) { Add-LabResult -Name "$Label custody reading" -Observed 'none' -Expected 'read'; return }
    foreach ($item in @(Get-LabProp $Reading 'items')) {
        if (-not (Get-LabProp $item 'exists')) { continue }
        $path = Get-LabProp $item 'path'
        $sddl = Get-LabProp $item 'sddl'
        $leaf = Split-Path -Leaf $path
        $owner = Get-LabSddlOwner $sddl
        $trustees = (@(Get-LabSddlTrustees $sddl | Sort-Object -Unique) -join ',')
        if ($path -like '*\identity' -or $path -like '*\identity\*') {
            Add-LabResult -Name "$Label $leaf owner, trustees" -Observed "$owner; $trustees" -Expected 'SY; SY'
        } elseif ($leaf -eq 'agent.toml' -or $leaf -eq 'server-ca.pem') {
            Add-LabResult -Name "$Label $leaf owner, protected, trustees" -Observed ("{0}; {1}; {2}" -f $owner, ($sddl -match 'D:P'), $trustees) -Expected 'SY; True; BA,SY'
        }
    }
}

# ---------------------------------------------------------------------------------------------
# The runbook's blocks: the inputs' directory, the bootstrap file, the setup, Burn's log
# ---------------------------------------------------------------------------------------------

# install.md :367-375: creates the directory with its protection and prints what it is; the
# runbook stops unless it prints exactly "Directory <SDDL> 0".
function New-LabProtectedDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: create $Path with $($script:CgDirectorySddl) and print its attributes, owner and DACL and entries"
        return $null
    }
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($script:CgDirectorySddl)
    $null = [System.IO.Directory]::CreateDirectory($Path, $security)
    $item = Get-Item -Force -LiteralPath $Path
    $line = '{0} {1} {2}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access'), @(Get-ChildItem -Force -LiteralPath $Path).Count
    Write-LabLog "inputs directory block printed: $line"
    return $line
}

# upgrade.md :237-243: an existing inputs' directory is used only while it prints this.
function Test-LabInputsDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: print $Path's attributes, owner and DACL, and stop unless they are Directory $($script:CgDirectorySddl)"
        return $true
    }
    $item = Get-Item -Force -LiteralPath $Path
    $line = '{0} {1}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
    Add-LabResult -Name "inputs directory $Path" -Observed $line -Expected "Directory $($script:CgDirectorySddl)"
    return ($line -eq "Directory $($script:CgDirectorySddl)")
}

# The runbook's directory: created new (the creation block), or, when it exists, checked as the
# upgrade checks it. Exits 1 when the runbook says to stop.
function Initialize-LabInputs {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($Path -match '\s') { Exit-Lab -Code 1 -Message "$Path holds a space; the runbook's directory has none" }
    if (-not (Test-LabDry) -and [System.IO.Directory]::Exists($Path)) {
        if (-not (Test-LabInputsDirectory -Path $Path)) { Exit-Lab -Code 1 -Message "the runbook stops: $Path is not the directory the installation created" }
        return
    }
    $line = New-LabProtectedDirectory -Path $Path
    if (Test-LabDry) { return }
    Add-LabResult -Name "inputs directory created $Path" -Observed $line -Expected "Directory $($script:CgDirectorySddl) 0"
    if ($line -ne "Directory $($script:CgDirectorySddl) 0") { Exit-Lab -Code 1 -Message 'the runbook stops: the directory printed something else' }
}

# install.md :381-394: copies a file into the inputs' directory, unless it is there already
# with the same SHA-256, and checks it; exits 1 on a mismatch, as the runbook stops.
function Copy-LabInput {
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination, [string]$Sha256)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: Copy-Item $Source $Destination; check its SHA-256 against $Sha256"
        return
    }
    if (-not [System.IO.File]::Exists($Destination)) {
        if (-not $Source -or -not [System.IO.File]::Exists($Source)) { Exit-Lab -Code 1 -Message "the runbook stops: $Destination is absent, and the parameter file names no source of it that exists" }
        Copy-Item -LiteralPath $Source -Destination $Destination
    }
    if ($Sha256) {
        $actual = Get-LabSha256 -Path $Destination
        Add-LabResult -Name "SHA-256 of $(Split-Path -Leaf $Destination)" -Observed ($actual -eq $Sha256.ToUpperInvariant()) -Expected $true -Note $actual
        if ($actual -ne $Sha256.ToUpperInvariant()) { Exit-Lab -Code 1 -Message 'the runbook stops: the SHA-256 differs' }
    }
}

# The token of a bootstrap file, read as the setup's run reads it (E3's SYSTEM run, which did not
# type it), so that the logs copied into the evidence can be checked for it.
function Read-LabBootstrapToken {
    param([Parameter(Mandatory = $true)][string]$Path)
    $secure = New-Object System.Security.SecureString
    if ([System.IO.File]::Exists($Path)) {
        $match = [regex]::Match([System.IO.File]::ReadAllText($Path), '(?m)^token = "([^"]*)"')
        if ($match.Success) { foreach ($c in $match.Groups[1].Value.ToCharArray()) { $secure.AppendChar($c) } }
        $match = $null
    }
    $secure.MakeReadOnly()
    return $secure
}

# Whether a file holds the token, in UTF-8 or UTF-16 (Burn's and Windows Installer's logs). The
# plain copy lives in this process alone, which ends with the run, as the runbook's PowerShell
# holds the token until it is closed (install.md :476).
function Test-LabFileHoldsSecret {
    param([Parameter(Mandatory = $true)][string]$Path, [System.Security.SecureString]$Secret)
    if ($null -eq $Secret -or $Secret.Length -eq 0) { return $false }
    $plain = [System.Net.NetworkCredential]::new('', $Secret).Password
    try {
        $bytes = Read-LabSharedBytes -Path $Path
        foreach ($encoding in @([System.Text.Encoding]::UTF8, [System.Text.Encoding]::Unicode)) {
            if ($encoding.GetString($bytes).Contains($plain)) { return $true }
        }
        return $false
    } finally {
        $plain = $null
    }
}

# What a bootstrap file holds, without a value of it: each key the runbook writes (install.md
# :384-406) with its value's length, how many other keys and lines there are, and whether the
# trust anchor is there. A setup that refuses its input exits 24 and its reason goes to a
# console no one reads when it runs as SYSTEM, so this is read before it starts. It reads one
# line at a time, as the runbook writes the file: a list over several lines is TOML too, and
# leaves the fingerprints unread (null) and its lines among the others. It does not check the
# file's syntax: a value without its quotes or a key given twice reads here as a good one does.
function Get-LabBootstrapShape {
    param([Parameter(Mandatory = $true)][string]$Path)
    $shape = [ordered]@{ exists = [System.IO.File]::Exists($Path); length = $null; utf8 = $null; byteOrderMark = $null; keys = [ordered]@{}; otherKeys = 0; otherLines = 0; anchorAbsolute = $null; anchorExists = $null; anchorSha256 = $null; fingerprints = $null; fingerprintsWellFormed = $null }
    if (-not $shape.exists) { return $shape }
    $bytes = Read-LabSharedBytes -Path $Path
    $shape.length = $bytes.Length
    $shape.byteOrderMark = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $text = $null
    try { $text = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($bytes); $shape.utf8 = $true } catch { $shape.utf8 = $false; return $shape }
    $known = 'server.url', 'server.heartbeat_url', 'server.trust_anchor_path', 'enrollment.token', 'setup.trust_anchor_sha256'
    $table = ''
    foreach ($line in ($text.TrimStart([char]0xFEFF) -split "`r?`n")) {
        if ($line -match '^\s*(#.*)?$') { continue }
        # Any table: the setup refuses one it does not know, and the keys under it are not the
        # runbook's.
        if ($line -match '^\s*\[([^\[\]]*)\]\s*(#.*)?$') {
            $table = $Matches[1].Trim()
            if ('server', 'enrollment', 'setup' -cnotcontains $table) { $shape.otherLines++ }
            continue
        }
        # Counted, never written: a token put on the wrong line would be in it.
        if ($line -notmatch '^\s*([A-Za-z0-9_]+)\s*=(.*)$') { $shape.otherLines++; continue }
        $key = "$table.$($Matches[1])"
        $value = $Matches[2].Trim()
        if ($known -cnotcontains $key) { $shape.otherKeys++; continue }
        $inner = $value
        if ($value -match '^"([^"]*)"\s*(#.*)?$' -or $value -match "^'([^']*)'\s*(#.*)?$") { $inner = $Matches[1] }
        $shape.keys[$key] = $inner.Length
        if ($key -ceq 'server.trust_anchor_path') {
            $shape.anchorAbsolute = ($inner -match '^[A-Za-z]:[\\/]')
            $shape.anchorExists = ($shape.anchorAbsolute -and [System.IO.File]::Exists($inner))
            # A reading beside the run: an anchor that cannot be read must not stop the setup's.
            if ($shape.anchorExists) { try { $shape.anchorSha256 = Get-LabSha256 -Path $inner } catch { $shape.anchorSha256 = 'unreadable' } }
        }
        if ($key -ceq 'setup.trust_anchor_sha256') {
            $quoted = '(?:"[^"]*"|''[^'']*'')'
            # A list that goes on in the next lines; a # inside a quoted text is of the text.
            if (($value -replace $quoted, '') -match '^\[[^\]]*(#.*)?$') { continue }
            $isList = ($value -match "^(\[\s*$quoted(?:\s*,\s*$quoted)*\s*,?\s*\])\s*(?:#.*)?$")
            $list = @()
            if ($isList) { $list = @([regex]::Matches($Matches[1], $quoted) | ForEach-Object { $_.Value.Substring(1, $_.Value.Length - 2) }) }
            $shape.fingerprints = $list.Count
            $shape.fingerprintsWellFormed = ($isList -and @($list | Where-Object { $_ -cnotmatch '^sha256:[0-9a-f]{64}$' }).Count -eq 0)
        }
    }
    return $shape
}

function New-LabDummyToken {
    $secure = New-Object System.Security.SecureString
    foreach ($c in $script:CgDummyToken.ToCharArray()) { $secure.AppendChar($c) }
    $secure.MakeReadOnly()
    return $secure
}

# install.md :420-442: bootstrap.toml created new with its protection before the token is
# written into it, with S's ports from the parameter file (enrollPort, heartbeatPort; 8444 and
# 8443 by default, install.md :445-446). -Scheme, -Fingerprints and -Sddl write the failure
# paths' variants.
function New-LabBootstrap {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Server,
        [Parameter(Mandatory = $true)][string]$AnchorPath,
        [Parameter(Mandatory = $true)][string[]]$Fingerprints,
        [System.Security.SecureString]$Token,
        [string]$Scheme = 'https',
        [string]$Sddl = $script:CgFileSddl
    )
    $enrollPort = [int](Get-LabParam 'enrollPort')
    $heartbeatPort = [int](Get-LabParam 'heartbeatPort')
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: write $Path new ($Sddl): server.url $Scheme`://$Server`:$enrollPort, heartbeat_url https://$Server`:$heartbeatPort, trust_anchor_path $AnchorPath, $($Fingerprints.Count) fingerprint(s), the token"
        return
    }
    if ($enrollPort -le 0 -or $heartbeatPort -le 0) { Exit-Lab -Code 1 -Message 'the parameter file gives no enrollPort or heartbeatPort' }
    if ($null -eq $Token -or $Token.Length -eq 0) { Exit-Lab -Code 1 -Message 'no enrollment token for the bootstrap file' }
    if ([System.IO.File]::Exists($Path)) { Exit-Lab -Code 1 -Message "$Path exists: the runbook's block creates it new; delete it first" }
    $list = (@($Fingerprints | ForEach-Object { '"{0}"' -f $_ }) -join ', ')
    $plain = [System.Net.NetworkCredential]::new('', $Token).Password
    $text = "[server]`nurl = `"$Scheme`://${Server}:$enrollPort`"`nheartbeat_url = `"https://${Server}:$heartbeatPort`"`ntrust_anchor_path = '$AnchorPath'`n`n[enrollment]`ntoken = `"$plain`"`n`n[setup]`ntrust_anchor_sha256 = [$list]`n"
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm($Sddl)
    $file = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $security)
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
        $file.Write($bytes, 0, $bytes.Length)
        [Array]::Clear($bytes, 0, $bytes.Length)
    } finally { $file.Close() }
    Remove-Variable -Name plain, text
    Write-LabLog "bootstrap written: $Path (the token is in it and nowhere in the evidence)"
}

function Remove-LabBootstrap {
    param([string]$Path)
    Invoke-LabAction -Describe "Remove-Item $Path (install.md :476-482)" -Action {
        if ([System.IO.File]::Exists($Path)) { Remove-Item -LiteralPath $Path }
        Add-LabResult -Name "bootstrap removed $(Split-Path -Leaf $Path)" -Observed (-not [System.IO.File]::Exists($Path)) -Expected $true
    }
}

# The id of a command key, as command-key.js prints it under the key and the agent logs it: the
# SHA-256 of its 32 bytes.
function Get-LabCommandKeyId {
    param([Parameter(Mandatory = $true)][string]$Key)
    $bytes = [Convert]::FromBase64String($Key.Replace('-', '+').Replace('_', '/') + '=')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ('sha256:' + [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()) } finally { $sha.Dispose() }
}

# The setup's command as the runbook writes it (install.md :458-462, :887-890, :909-912;
# upgrade.md :260-263, :348-351), started with Start-Process -Wait -PassThru, which keeps a
# windowed program's exit code. -NoWait returns the process for E8's interruptions;
# -DefaultLog gives no -log, so that Burn writes its log where it does by itself (E3). -Secret is
# the bootstrap file's token: each log is read for it before it is copied into the evidence. Every
# run that installs, an upgrade and a reinstallation among them, gives the endpoint the parameter
# file's commandKey, the server's, which is public (install.md, *The server's command key*): the
# one it has already changes nothing. A file without it leaves the endpoint the one it has, or none.
function Start-LabSetup {
    param(
        [Parameter(Mandatory = $true)][string]$Setup,
        [ValidateSet('install', 'uninstall', 'repair')][string]$Action = 'install',
        [string]$Bootstrap,
        [System.Security.SecureString]$Secret,
        [switch]$Purge,
        [switch]$Window,
        [switch]$DefaultLog,
        [string]$LogDir,
        [string]$Label = 'setup',
        [switch]$NoWait
    )
    $arguments = New-Object System.Collections.Generic.List[string]
    if ($Action -eq 'uninstall') { $arguments.Add('-uninstall') }
    if ($Action -eq 'repair') { $arguments.Add('-repair') }
    if ($Purge) { $arguments.Add('CG_PURGE=yes') }
    if (-not $Window) { $arguments.Add('-quiet') }
    $arguments.Add('-norestart')
    $log = $null
    if (-not $DefaultLog) {
        if (-not $LogDir) { $LogDir = Split-Path -Parent $Setup }
        $log = Join-Path $LogDir ('{0}-{1}.log' -f $Label, [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))
        $arguments.Add('-log')
        $arguments.Add($log)
    }
    if ($Bootstrap) { $arguments.Add("CG_BOOTSTRAP=$Bootstrap") }
    $commandKey = Get-LabParam 'commandKey'
    if ($commandKey -and $Action -eq 'install') { $arguments.Add("CG_COMMAND_KEY=$commandKey") }
    foreach ($argument in $arguments) {
        if ($argument -match '\s') { Exit-Lab -Code 1 -Message "a setup argument holds a space, which the runbook's command does not quote: $argument" }
    }
    $shown = '{0} {1}' -f $Setup, ($arguments -join ' ')
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: Start-Process -Wait -PassThru $shown"
        return $null
    }
    Write-LabLog "setup started: $shown"
    $start = [DateTime]::UtcNow
    $run = [pscustomobject]@{ Label = $Label; Setup = $Setup; Arguments = $shown; Log = $log; StartUtc = $start; EndUtc = $null; ExitCode = $null; Hex = $null; Process = $null; Secret = $Secret }
    if ($NoWait) {
        $run.Process = Start-Process -FilePath $Setup -ArgumentList $arguments.ToArray() -PassThru
        $null = $run.Process.Handle
        return $run
    }
    $process = Start-Process -FilePath $Setup -ArgumentList $arguments.ToArray() -Wait -PassThru
    $run.Process = $process
    return (Complete-LabSetup -Run $run)
}

# The run's end: its exit code, in decimal and as Burn's log writes it, the lines that carry the
# result (install.md :680-688; upgrade.md :328-334), Burn's and the MSI's logs copied.
function Complete-LabSetup {
    param([Parameter(Mandatory = $true)]$Run, [int]$TimeoutSeconds = 1800)
    if (-not $Run.Process.HasExited) { [void]$Run.Process.WaitForExit($TimeoutSeconds * 1000) }
    $Run.EndUtc = [DateTime]::UtcNow
    if ($Run.Process.HasExited) {
        $Run.ExitCode = $Run.Process.ExitCode
        $Run.Hex = ConvertTo-LabHex -Code $Run.ExitCode
    }
    Write-LabLog ("setup ended: exit {0} ({1}) after {2:n1} s" -f $Run.ExitCode, $Run.Hex, ($Run.EndUtc - $Run.StartUtc).TotalSeconds)
    $lines = @()
    if ($Run.Log -and [System.IO.File]::Exists($Run.Log)) {
        $base = [System.IO.Path]::GetFileNameWithoutExtension($Run.Log)
        $copied = Copy-LabSetupLogs -Files @(Get-ChildItem -LiteralPath (Split-Path -Parent $Run.Log) -Filter "$base*.log") -Secret $Run.Secret
        if ($copied -contains (Split-Path -Leaf $Run.Log)) { $lines = @(Get-LabBurnLines -Path $Run.Log) }
    }
    $Run.Secret = $null
    foreach ($line in $lines) { Write-LabLog "burn: $line" }
    Save-LabJson -Name "setup-$($Run.Label)" -Object ([ordered]@{
            arguments = $Run.Arguments
            startUtc  = Format-LabUtc $Run.StartUtc
            endUtc    = Format-LabUtc $Run.EndUtc
            exitCode  = $Run.ExitCode
            hex       = $Run.Hex
            log       = $Run.Log
            burnLines = $lines
        })
    return $Run
}

# Copies Burn's and the MSI's logs into the evidence's burn\, each read first for the bootstrap
# file's token (install.md :688 says no log holds it): a log that holds it is not copied, and the
# reading is recorded. Returns the names copied.
function Copy-LabSetupLogs {
    param([System.IO.FileInfo[]]$Files, [System.Security.SecureString]$Secret)
    $folder = Join-Path $script:Lab.Evidence 'burn'
    [void][System.IO.Directory]::CreateDirectory($folder)
    $copied = @()
    $holding = @()
    foreach ($file in @($Files)) {
        if (-not $file) { continue }
        if (Test-LabFileHoldsSecret -Path $file.FullName -Secret $Secret) { $holding += $file.Name; continue }
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $folder $file.Name)
        $copied += $file.Name
    }
    if ($null -ne $Secret -and $Secret.Length -gt 0) {
        Add-LabResult -Name 'logs that hold the bootstrap file''s token (not copied)' -Observed ($holding -join ',') -Expected '' -Note "$(@($Files).Count) log(s) read"
    }
    return $copied
}

function Get-LabBurnLines {
    param([string]$Path)
    $patterns = 'Applying execute package', 'Applied execute package', 'Applied rollback package', 'Applied non-vital package', 'Apply complete', 'Exit code', 'Bootstrapper application aborted', 'Skipping rollback', 'Process returned error'
    return @(Select-String -LiteralPath $Path -SimpleMatch -Pattern $patterns | ForEach-Object { $_.Line })
}

# A Burn log line's own time, [pid:tid][yyyy-MM-ddTHH:mm:ss], the endpoint's local time, as UTC
# with the offset given (minutes east of UTC).
function ConvertFrom-LabBurnTime {
    param([string]$Line, [double]$UtcOffsetMinutes)
    $match = [regex]::Match($Line, '^\[[0-9A-Fa-f]+:[0-9A-Fa-f]+\]\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?)\]')
    if (-not $match.Success) { return $null }
    $local = [DateTime]::ParseExact($match.Groups[1].Value.Substring(0, 19), 'yyyy-MM-ddTHH:mm:ss', $script:CgInvariant)
    return [DateTime]::SpecifyKind($local.AddMinutes(-$UtcOffsetMinutes), [DateTimeKind]::Utc)
}

# ---------------------------------------------------------------------------------------------
# The custody verb (install.md :549-672)
# ---------------------------------------------------------------------------------------------

# install.md :568-596: its inputs' directory, created new, and cg-setup.exe copied into it with
# Administrators as its owner; exits 1 when the runbook says to stop.
function Install-LabCustodyVerb {
    param([Parameter(Mandatory = $true)][string]$Directory, [string]$Source, [string]$Sha256)
    $exe = Join-Path $Directory 'cg-setup.exe'
    if (-not $Sha256) { Exit-Lab -Code 1 -Message "the custody verb's SHA-256, its line in SHA256SUMS, is required" }
    if (-not (Test-LabDry) -and [System.IO.File]::Exists($exe)) {
        Add-LabResult -Name 'custody verb present' -Observed (Get-LabSha256 -Path $exe) -Expected $Sha256.ToUpperInvariant()
        return $exe
    }
    if (-not (Test-LabDry) -and [System.IO.Directory]::Exists($Directory)) { Exit-Lab -Code 1 -Message "the runbook stops: $Directory exists and is not created new" }
    $line = New-LabProtectedDirectory -Path $Directory
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: copy $Source into $Directory\cg-setup.exe created new with owner O:BA, then print its owner and DACL and compare its SHA-256 with $Sha256"
        return $exe
    }
    Add-LabResult -Name 'custody directory created' -Observed $line -Expected "Directory $($script:CgDirectorySddl) 0"
    if ($line -ne "Directory $($script:CgDirectorySddl) 0") { Exit-Lab -Code 1 -Message 'the runbook stops: the directory printed something else' }
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm('O:BA')
    $bytes = [System.IO.File]::ReadAllBytes($Source)
    $file = New-Object System.IO.FileStream($exe, [System.IO.FileMode]::CreateNew, [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $security)
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Close() }
    $item = Get-Item -Force -LiteralPath $exe
    $printed = '{0} {1}' -f $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access'), ((Get-LabSha256 -Path $exe) -eq $Sha256.ToUpperInvariant())
    Add-LabResult -Name 'custody verb copied' -Observed $printed -Expected 'O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA) True'
    if ($printed -ne 'O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA) True') { Exit-Lab -Code 1 -Message 'the runbook stops: the copy printed something else' }
    return $exe
}

# The verb's show (no argument) or a dry run (--mode=<mode>): its ASCII lines saved, its exit
# code and its mode line returned. Never --plan: no script of this folder acts with the verb.
function Invoke-LabCustodyRead {
    param([Parameter(Mandatory = $true)][string]$Exe, [string]$Mode)
    $arguments = 'custody'
    $name = 'custody-show'
    if ($Mode) { $arguments = "custody --mode=$Mode"; $name = "custody-dry-run-$Mode" }
    $run = Invoke-LabNative -Name $name -FilePath $Exe -Arguments $arguments
    if (-not $run) { return $null }
    $modeLine = @($run.Stdout | Where-Object { $_ -match '^mode ' }) | Select-Object -First 1
    $flagged = @($run.Stdout | Where-Object { $_ -match '^(not-repaired|identity|may-hold-identity|plan) ' })
    foreach ($line in $flagged) { Write-LabLog "custody: $line" }
    Add-LabResult -Name "$name exit code" -Observed $run.ExitCode -Expected 0 -Note "$modeLine"
    return [pscustomobject]@{ ExitCode = $run.ExitCode; ModeLine = $modeLine; Flagged = $flagged }
}

# ---------------------------------------------------------------------------------------------
# The service's control, as the runbook gives it
# ---------------------------------------------------------------------------------------------

function Stop-LabService {
    param([int]$TimeoutSeconds = 120)
    [void](Invoke-LabNative -Name 'sc-stop' -FilePath 'sc.exe' -Arguments "stop $($script:CgService)")
    $elapsed = Wait-LabCondition -Describe 'the service is stopped' -TimeoutSeconds $TimeoutSeconds -Condition { $s = Get-LabService; (-not $s.Exists) -or $s.State -eq 'Stopped' }
    [void](Invoke-LabNative -Name 'sc-query' -FilePath 'sc.exe' -Arguments "query $($script:CgService)")
    return $elapsed
}

function Start-LabService {
    param([int]$TimeoutSeconds = 120)
    [void](Invoke-LabNative -Name 'sc-start' -FilePath 'sc.exe' -Arguments "start $($script:CgService)")
    return (Wait-LabCondition -Describe 'the service is running' -TimeoutSeconds $TimeoutSeconds -Condition { (Get-LabService).State -eq 'Running' })
}

# [heartbeat] request_timeout_seconds in agent.toml's text, 10 when the key is absent, as the
# setup leaves it (configuration.md, its table of the agent's keys). It reads the key's plain
# form alone and does not check its table: written under another one, the agent ignores it.
function Get-LabRequestTimeout {
    param([string]$Text)
    $match = [regex]::Match($Text, '(?m)^[ \t]*request_timeout_seconds[ \t]*=[ \t]*(\d+)')
    if ($match.Success) { return [int]$match.Groups[1].Value }
    return 10
}

# configuration.md :618-659: a change to agent.toml as the runbook makes it. The inputs'
# directory checked (created when absent), the service stopped, agent.toml copied there, the
# copy edited by -Edit (given the text, it returns the new text), the copy's text written into
# agent.toml while the service is stopped and agent.toml unchanged (which keeps its owner, DACL
# and file ID), the copy deleted. The service is left stopped; returns agent.toml's former text.
function Set-LabAgentConfig {
    param([Parameter(Mandatory = $true)][string]$Dir, [Parameter(Mandatory = $true)][scriptblock]$Edit, [string]$Describe = 'a change')
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: configuration.md :618-659 for $Describe`: check $Dir, stop the service, copy agent.toml to $Dir\agent.toml.edit, edit the copy, write its text into agent.toml while the service is stopped and agent.toml unchanged, delete the copy"
        return $null
    }
    if (-not [System.IO.Directory]::Exists($Dir)) { Initialize-LabInputs -Path $Dir }
    elseif (-not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir is not the directory the installation created" }
    [void](Stop-LabService)
    $config = Join-Path $script:CgAgentDir 'agent.toml'
    $copy = Join-Path $Dir 'agent.toml.edit'
    Copy-Item -LiteralPath $config -Destination $copy
    $before = (Get-FileHash -LiteralPath $copy).Hash
    $original = [System.IO.File]::ReadAllText($copy)
    $edited = & $Edit $original
    [System.IO.File]::WriteAllText($copy, $edited, $script:CgUtf8)
    if ((Get-LabService).State -eq 'Stopped' -and (Get-FileHash -LiteralPath $config).Hash -eq $before) {
        [System.IO.File]::WriteAllText($config, [System.IO.File]::ReadAllText($copy))
        Add-LabResult -Name "agent.toml written ($Describe)" -Observed 'written' -Expected 'written'
    } else {
        Add-LabResult -Name "agent.toml written ($Describe)" -Observed 'not written: the service is not stopped, or agent.toml changed since the copy' -Expected 'written'
        Remove-Item -LiteralPath $copy
        Exit-Lab -Code 1
    }
    Remove-Item -LiteralPath $copy
    return $original
}

# install.md :704-712: sc.exe's five readings saved raw, and their values read from CIM, the
# registry and sdshow's SDDL (no label of sc.exe's text is parsed).
function Save-LabServiceRecord {
    param([string]$Label = 'service')
    foreach ($verb in 'query', 'qc', 'qfailure', 'qfailureflag', 'sdshow') {
        [void](Invoke-LabNative -Name "sc-$verb" -FilePath 'sc.exe' -Arguments "$verb $($script:CgService)")
    }
    if (Test-LabDry) { Write-LabLog 'DRY-RUN: read the service from CIM, its failure actions from the registry'; return $null }
    $service = Get-LabService
    $failure = Get-LabFailureActions
    Save-LabJson -Name "service-$Label" -Object ([ordered]@{ service = $service; failureActions = $failure })
    return [pscustomobject]@{ Service = $service; FailureActions = $failure }
}

function Get-LabServiceDacl {
    if (Test-LabDry) { return $null }
    $run = Invoke-LabNative -Name 'sc-sdshow' -FilePath 'sc.exe' -Arguments "sdshow $($script:CgService)"
    $sddl = ((@($run.Stdout) | Where-Object { $_ }) -join '').Trim()
    $index = $sddl.IndexOf('D:')
    if ($index -lt 0) { return $null }
    $dacl = $sddl.Substring($index)
    $end = $dacl.IndexOf('S:')
    if ($end -gt 0) { $dacl = $dacl.Substring(0, $end) }
    return $dacl
}

# ---------------------------------------------------------------------------------------------
# The collector
# ---------------------------------------------------------------------------------------------

# The endpoint's state, as the next setup or the custody verb would meet it: the service and its
# failure actions, the ETW session, the registered products, Windows Installer's interrupted
# work, Burn's package cache, the data directory read as SYSTEM, the sessions, the free space,
# the events and the agent's log since SinceUtc.
function Save-LabState {
    param([string]$Label = 'state', $SinceUtc, [switch]$NoSystemRead)
    if ($null -eq $SinceUtc) { $SinceUtc = [DateTime]::UtcNow.AddHours(-1) }
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: collect the endpoint's state ($Label): service, failure actions, ETW sessions, products, Windows Installer's InProgress, C:\Config.Msi, Burn's cache, the data directory as SYSTEM, sessions, free space, events and the agent's log since $(Format-LabUtc $SinceUtc)"
        return
    }
    $configMsi = Join-Path $env:SystemDrive 'Config.Msi'
    $cache = Join-Path $env:ProgramData 'Package Cache'
    $renames = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
    $state = [ordered]@{
        label               = $Label
        atUtc               = Format-LabUtc ([DateTime]::UtcNow)
        service             = Get-LabService
        failureActions      = Get-LabFailureActions
        etwSession          = Test-LabEtwSession
        products            = @(Get-LabInstalledProducts)
        agentExe            = Get-LabFileRecord -Path $script:CgAgentExe
        dataRootExists      = [System.IO.Directory]::Exists($script:CgData)
        installerInProgress = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress'
        pendingRenameCount  = if ($renames) { @(Get-LabProp $renames 'PendingFileRenameOperations' | Where-Object { $_ }).Count } else { 0 }
        configMsi           = if ([System.IO.Directory]::Exists($configMsi)) { @(Get-ChildItem -Force -LiteralPath $configMsi | ForEach-Object { '{0} {1}' -f $_.Name, $_.Length }) } else { $null }
        packageCache        = if ([System.IO.Directory]::Exists($cache)) { @(Get-ChildItem -Force -LiteralPath $cache | Where-Object { $_.Name -like 'cg-setup-*' -or (Get-ChildItem -LiteralPath $_.FullName -Filter 'cyberguard-agent-*' -ErrorAction SilentlyContinue) } | ForEach-Object { $_.Name }) } else { $null }
        sessions            = Get-LabSessionState
        freeBytes           = Get-LabFreeBytes
    }
    Save-LabJson -Name "state-$Label" -Object $state
    [void](Save-LabServiceRecord -Label $Label)
    if (-not $NoSystemRead) { [void](Read-LabIdentity -Label $Label) }
    [void](Save-LabEvents -Label $Label -SinceUtc $SinceUtc)
    [void](Read-LabAgentLog -SinceUtc $SinceUtc -Label "agent-log-$Label")
    Write-LabLog "state $Label saved: service $($state.service.State), data root $($state.dataRootExists), products $($state.products.Count)"
    return $state
}

# ---------------------------------------------------------------------------------------------
# A run that goes on across restarts and with nobody there (E15, E16, E17)
# ---------------------------------------------------------------------------------------------

$script:CgPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

# A task of PowerShell's as SYSTEM, one at a time and with no limit of time. Priority 7 is the Task
# Scheduler's own default; 4 is a program's usual one.
function Register-LabSystemTask {
    param([string]$Name, [string]$Arguments, $Trigger, [int]$Priority = 7, [switch]$Wake)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -Priority $Priority -WakeToRun:$Wake
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $action = New-ScheduledTaskAction -Execute $script:CgPowerShell -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass $Arguments"
    [void](Register-ScheduledTask -Force -TaskName $Name -Action $action -Trigger $Trigger -Principal $principal -Settings $settings)
}

# One line for the operator: in the run's log, and in the file his window shows.
function Show-LabLine {
    param([string]$Path, [string]$Text)
    Write-LabLog "operator: $Text"
    Add-LabText -Path $Path -Text ('{0}  {1}' -f (Get-Date -Format 'HH:mm'), $Text + "`r`n")
}

# The operator's window: the last lines of Path, now and at each sign-in of whoever runs this. Its
# task ends by itself after 12 hours.
function Register-LabWindow {
    param([string]$Name, [string]$Path)
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $user
    $logon.EndBoundary = (Get-Date).AddHours(12).ToString('s')
    $window = New-ScheduledTaskAction -Execute $script:CgPowerShell -Argument "-NoProfile -Command `"Get-Content -LiteralPath '$Path' -Encoding UTF8 -Tail 4 -Wait`""
    [void](Register-ScheduledTask -Force -TaskName $Name -Action $window -Trigger $logon -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest) -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -DeleteExpiredTaskAfter (New-TimeSpan -Seconds 30)))
    Start-ScheduledTask -TaskName $Name
}

# Why nobody would see that window, or $null: it opens for who runs this, at the console.
function Get-LabConsoleRefusal {
    $console = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($console -ne $user) { return "the window opens for $user, and '$console' is signed in: sign in as the administrator who runs this" }
    return $null
}

# Says a word to whoever drives S: starts a copy of ping.exe with that name, which runs about
# Seconds. The agent reports its start, isolated or not, and lab-server-response.sh starts --image
# finds it. Returns the process.
function Start-LabSign {
    param([string]$Folder, [string]$Name, [int]$Seconds = 1)
    $program = Join-Path $Folder $Name
    if (-not [System.IO.File]::Exists($program)) { Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\PING.EXE') -Destination $program }
    return (Start-Process -FilePath $program -ArgumentList "-n $Seconds 127.0.0.1" -WindowStyle Hidden -PassThru)
}

# The power plan in use.
function Get-LabPlan { return (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes').ActivePowerScheme }

# Copy, a new GUID, becomes a copy of Plan that allows wake timers and never sleeps by itself, and
# the plan in use. Who calls it has written both down first, for Restore-LabPlan.
function Set-LabAwakePlan {
    param([string]$Plan, [string]$Copy)
    # The last one is the sleep of a computer a timer woke with no one at it.
    $settings = @('rtcwake 1', 'standbyidle 0', 'hibernateidle 0', '7bc4a2f9-d8fc-4469-b07b-33eb785aaca0 0')
    foreach ($arguments in @("/duplicatescheme $Plan $Copy") + @($settings | ForEach-Object { "/setacvalueindex $Copy sub_sleep $_" }) + @("/setactive $Copy")) {
        $run = Invoke-LabNative -Name 'plan' -FilePath 'powercfg.exe' -Arguments $arguments
        if ($run.ExitCode -ne 0) { throw "powercfg $arguments ended $($run.ExitCode)" }
    }
}

function Restore-LabPlan {
    param([string]$Plan, [string]$Copy)
    $run = Invoke-LabNative -Name 'plan-back' -FilePath 'powercfg.exe' -Arguments "/setactive $Plan"
    if ($run.ExitCode -ne 0) { throw "powercfg ended $($run.ExitCode)" }
    [void](Invoke-LabNative -Name 'plan-delete' -FilePath 'powercfg.exe' -Arguments "/delete $Copy")
}

# ---------------------------------------------------------------------------------------------
# Filling a volume (E6's persistent log failure, E8's setup with less room than its payload)
# ---------------------------------------------------------------------------------------------

# Fills the volume of Folder with files under Folder until at most LeaveBytes stay free, with
# fsutil's exit codes recorded; returns the files made. A Folder that exists is a run's leftover
# (a session killed while the volume was full): the run stops, and the checkpoint's revert, which
# these runs start from, removes it.
function New-LabFiller {
    param([Parameter(Mandatory = $true)][string]$Folder, [int64]$LeaveBytes = 0)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: fill the volume of $Folder with fsutil file createnew until $LeaveBytes bytes stay free"
        return @()
    }
    if ([System.IO.Directory]::Exists($Folder)) { Exit-Lab -Code 1 -Message "$Folder exists, an earlier run's filler: revert the checkpoint" }
    [void][System.IO.Directory]::CreateDirectory($Folder)
    $drive = (Split-Path -Qualifier $Folder)
    $made = @()
    $chunk = [int64]0
    for ($i = 0; $i -lt 64; $i++) {
        $free = Get-LabFreeBytes -Drive $drive
        $want = $free - $LeaveBytes
        if ($want -le 4096) { break }
        if ($chunk -eq 0 -or $chunk -gt $want) { $chunk = $want }
        $path = Join-Path $Folder ('filler-{0:d2}.bin' -f $i)
        $run = Invoke-LabNative -Name "fsutil-filler-$i" -FilePath 'fsutil.exe' -Arguments "file createnew `"$path`" $chunk"
        if ($run.ExitCode -eq 0) { $made += $path } else { $chunk = [int64][math]::Floor($chunk / 2) }
        if ($chunk -lt 4096) { break }
    }
    Add-LabResult -Name "free bytes on $drive after the filler" -Observed (Get-LabFreeBytes -Drive $drive) -Note "target $LeaveBytes; files $($made.Count)"
    return $made
}

function Remove-LabFiller {
    param([string[]]$Files, [string]$Folder)
    Invoke-LabAction -Describe "remove the filler files in $Folder" -Action {
        foreach ($file in @($Files)) { if ($file -and [System.IO.File]::Exists($file)) { Remove-Item -LiteralPath $file -Force } }
        if ($Folder -and [System.IO.Directory]::Exists($Folder) -and @(Get-ChildItem -Force -LiteralPath $Folder).Count -eq 0) { [System.IO.Directory]::Delete($Folder, $false) }
        Sync-LabPending
        Add-LabResult -Name 'free bytes after the filler was removed' -Observed (Get-LabFreeBytes -Drive (Split-Path -Qualifier $Folder))
    }
}
