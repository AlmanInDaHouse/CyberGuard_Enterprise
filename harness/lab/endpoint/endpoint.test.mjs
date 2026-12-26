// The guard and the parameter file of harness/lab/endpoint (docs/product/validation-plan.md, P1.5
// to P1.7), tested on the development host: Windows PowerShell 5.1 dot-sources common.ps1 and
// calls its pure functions with fixtures, and each script runs with -DryRun, which must refuse
// with exit code 2 and the mark's reason. No script runs past its guard. Windows alone; CI does
// not run it.
//
//   node --test harness/lab/endpoint/endpoint.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repository = path.join(here, '..', '..', '..');
const common = path.join(here, 'common.ps1');
const example = path.join(here, 'lab-params.example.json');
const examplePe = path.join(here, 'lab-params.example.pe.json');
const windows = process.platform === 'win32';
const markPath = 'C:' + path.win32.sep + path.win32.join('cg-lab', 'lab-host.json');

// Runs a Windows PowerShell command with common.ps1 dot-sourced; the fixtures reach it through the
// environment, so that no path is quoted into the command.
function ps(body, env = {}) {
  const command = `$ErrorActionPreference = 'Stop'; . $env:CG_T_COMMON; ${body}`;
  const run = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command], {
    encoding: 'utf8',
    env: { ...process.env, CG_T_COMMON: common, ...env },
    timeout: 120000,
  });
  return run;
}

// Runs PowerShell that prints one JSON document, and returns it parsed.
function psJson(body, env = {}) {
  const run = ps(`${body} | ConvertTo-Json -Depth 6 -Compress`, env);
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

test('the mark: computer name, roles, form', { skip: !windows }, () => {
  const cases = psJson(`
    $mark = ConvertFrom-Json '{"role":"V-11","computerName":"CG-V11"}'
    [ordered]@{
      ok           = [string](Get-LabMarkRefusal -Mark $mark -Roles 'V-11','PE' -MachineName 'cg-v11')
      otherPc      = [string](Get-LabMarkRefusal -Mark $mark -Roles 'V-11' -MachineName 'OTHER')
      otherRole    = [string](Get-LabMarkRefusal -Mark $mark -Roles 'PE','DC' -MachineName 'CG-V11')
      list         = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":["V-11"],"computerName":"CG-V11"}') -Roles 'V-11' -MachineName 'CG-V11')
      listRole     = [string](Get-LabMarkRole -Mark (ConvertFrom-Json '{"role":["S","H3"],"computerName":"H3"}') -Roles 'V-11')
      caseRole     = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"v-11","computerName":"CG-V11"}') -Roles 'V-11' -MachineName 'CG-V11')
      noName       = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"V-11"}') -Roles 'V-11' -MachineName 'CG-V11')
      notObject    = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '"V-11"') -Roles 'V-11' -MachineName 'CG-V11')
      linuxRole    = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"S","computerName":"CG-V11"}') -Roles 'V-11' -MachineName 'CG-V11')
      breaksV11    = [string](Get-LabMarkRefusal -Mark $mark -Roles 'V-11' -MachineName 'CG-V11' -Breaks 'a broken thing')
      breaksPe     = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"PE","computerName":"CG-PE"}') -Roles 'V-11','PE' -MachineName 'CG-PE' -Breaks 'a broken thing')
      breaksDcList = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":["V-11","DC"],"computerName":"CG-DC"}') -Roles 'V-11' -MachineName 'CG-DC' -Breaks 'a broken thing')
      peNoBreaks   = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"PE","computerName":"CG-PE"}') -Roles 'V-11','PE' -MachineName 'CG-PE')
    }`);
  assert.equal(cases.ok, '');
  assert.match(cases.otherPc, /names the computer CG-V11, not this one \(OTHER\)/);
  assert.match(cases.otherRole, /names the role V-11; this script runs on PE, DC alone/);
  assert.equal(cases.list, '');
  assert.equal(cases.listRole, '');
  assert.match(cases.caseRole, /names no Windows lab role/);
  assert.match(cases.noName, /names no computerName/);
  assert.match(cases.notObject, /is not a JSON object/);
  assert.match(cases.linuxRole, /names no Windows lab role/);
  // -Breaks refuses PE and DC with its reason, whatever the script's Roles, and no other role.
  assert.equal(cases.breaksV11, '');
  assert.equal(cases.breaksPe, 'the lab mark names PE: this run leaves the endpoint broken on purpose (a broken thing) and runs on a disposable virtual machine alone, never on PE or DC');
  assert.match(cases.breaksDcList, /^the lab mark names DC: this run leaves the endpoint broken on purpose \(a broken thing\)/);
  assert.equal(cases.peNoBreaks, '');
});

// The roles of each step of e5-crash.ps1 and each case of e6-limits.ps1, read from the scripts
// with PowerShell's parser (their literal tables, never run), against the plan's lab of 2026-12-20
// (validation-plan.md, P6): PE takes what leaves the endpoint whole and is refused, with the
// reason, what breaks it on purpose, as DC is.
test('E5 and E6: per-step roles, PE taken or refused with the reason', { skip: !windows }, () => {
  const tables = psJson(`
    function Read-StepTables([string]$File, [string]$Selector, [string]$RolesName, [string]$BreaksName) {
      $tokens = $null; $errors = $null
      $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$tokens, [ref]$errors)
      if (@($errors).Count -gt 0) { throw "$File does not parse" }
      $value = {
        param([string]$Name)
        $found = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq ('$' + $Name) }, $false))
        if ($found.Count -ne 1) { throw "$File assigns $Name $($found.Count) times" }
        $found[0].Right.Expression.SafeGetValue()
      }
      $roles = & $value $RolesName
      $breaks = & $value $BreaksName
      $parameter = @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -ceq $Selector })[0]
      $set = @(@($parameter.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' })[0].PositionalArguments | ForEach-Object { $_.Value })
      $steps = [ordered]@{}
      foreach ($step in $set) {
        $steps[$step] = [ordered]@{
          roles = @($roles[$step])
          pe    = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"PE","computerName":"CG-PE"}') -Roles $roles[$step] -Breaks $breaks[$step] -MachineName 'CG-PE')
          dc    = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"DC","computerName":"CG-DC"}') -Roles $roles[$step] -Breaks $breaks[$step] -MachineName 'CG-DC')
          v10   = [string](Get-LabMarkRefusal -Mark (ConvertFrom-Json '{"role":"V-10","computerName":"CG-V10"}') -Roles $roles[$step] -Breaks $breaks[$step] -MachineName 'CG-V10')
        }
      }
      [ordered]@{ set = $set; keys = @($roles.Keys | Sort-Object); breakKeys = @($breaks.Keys | Sort-Object); steps = $steps }
    }
    [ordered]@{
      e5 = Read-StepTables -File $env:CG_T_E5 -Selector 'Step' -RolesName 'StepRoles' -BreaksName 'StepBreaks'
      e6 = Read-StepTables -File $env:CG_T_E6 -Selector 'Case' -RolesName 'CaseRoles' -BreaksName 'CaseBreaks'
    }`, { CG_T_E5: path.join(here, 'e5-crash.ps1'), CG_T_E6: path.join(here, 'e6-limits.ps1') });
  const whole = ['PE', 'V-10', 'V-11', 'V-2019'];
  const disposable = ['V-10', 'V-11', 'V-2019'];
  const expected = {
    e5: { taken: ['kills', 'reset', 'stop', 'revoked'], refused: { config: 'a refused agent.toml', identity: 'identity\\ taken by the administrator', anchor: 'another CA\'s certificate in server-ca.pem' } },
    e6: { taken: ['stall', 'rotation'], refused: { 'log-fill': 'the system volume filled' } },
  };
  for (const [script, want] of Object.entries(expected)) {
    const got = tables[script];
    // Every step of the script's ValidateSet has its roles, and only those steps.
    assert.deepEqual([...got.set].sort(), [...got.keys].sort(), script);
    assert.deepEqual([...got.breakKeys].sort(), Object.keys(want.refused).sort(), script);
    for (const step of want.taken) {
      const s = got.steps[step];
      assert.deepEqual([...s.roles].sort(), whole, `${script} ${step}`);
      assert.equal(s.pe, '', `${script} ${step} on PE`);
      assert.equal(s.v10, '', `${script} ${step} on V-10`);
      assert.match(s.dc, /names the role DC; this script runs on V-10, V-11, V-2019, PE alone$/, `${script} ${step} on DC`);
    }
    for (const [step, reason] of Object.entries(want.refused)) {
      const s = got.steps[step];
      assert.deepEqual([...s.roles].sort(), disposable, `${script} ${step}`);
      assert.equal(s.pe, `the lab mark names PE: this run leaves the endpoint broken on purpose (${reason}) and runs on a disposable virtual machine alone, never on PE or DC`, `${script} ${step} on PE`);
      assert.equal(s.dc, `the lab mark names DC: this run leaves the endpoint broken on purpose (${reason}) and runs on a disposable virtual machine alone, never on PE or DC`, `${script} ${step} on DC`);
      assert.equal(s.v10, '', `${script} ${step} on V-10`);
    }
  }
  // The tables are what the guard reads: each script passes them to Enter-Lab.
  const e5 = readFileSync(path.join(here, 'e5-crash.ps1'), 'utf8');
  assert.match(e5, /^Enter-Lab -Experiment 'e5' -Step \$Step -Roles \$StepRoles\[\$Step\] -Breaks \$StepBreaks\[\$Step\] /m);
  const e6 = readFileSync(path.join(here, 'e6-limits.ps1'), 'utf8');
  assert.match(e6, /^if \(\$Case\) \{ \$roles = \$CaseRoles\[\$Case\] \}$/m);
  assert.match(e6, /^Enter-Lab -Experiment 'e6' -Step "\$Case-\$Phase" -Roles \$roles -Breaks \$CaseBreaks\[\$Case\] /m);
  // log-fill keeps asking for -Disposable on the machines it runs on.
  assert.match(e6, /elseif \(\$Case -eq 'log-fill' -and -not \$Disposable\)/);
});

test('the mark is refused when another account could change it', { skip: !windows }, () => {
  // A mark the unelevated user wrote is the user's: the guard refuses it, as it refuses a mark a
  // standard user made on a machine outside the lab.
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-mark-'));
  try {
    const mark = path.join(dir, 'lab-host.json');
    writeFileSync(mark, JSON.stringify({ role: 'V-11', computerName: 'CG-V11' }));
    const result = psJson(`[ordered]@{ refusal = [string](Test-LabMark -Roles 'V-11' -Path $env:CG_T_MARK -MachineName 'CG-V11').Refusal }`, { CG_T_MARK: mark });
    assert.match(result.refusal, /is not SYSTEM's and Administrators' alone: .* is owned by S-1-5-21-/);
    const absent = psJson(`[ordered]@{ refusal = [string](Test-LabMark -Roles 'V-11' -Path $env:CG_T_MARK).Refusal }`, { CG_T_MARK: path.join(dir, 'none.json') });
    assert.match(absent.refusal, /is absent: this is not a marked lab host/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the parameter file: another machine, a lacking value, a wrong form', { skip: !windows }, () => {
  const cases = psJson(`
    $ex = ConvertFrom-Json ([IO.File]::ReadAllText($env:CG_T_EXAMPLE))
    $pe = ConvertFrom-Json ([IO.File]::ReadAllText($env:CG_T_EXAMPLE_PE))
    $known = @($script:CgParameterKinds.Keys)
    $notFiles = @($known | Where-Object { $script:CgParameterKinds[$_] -ne 'file' })
    $peKeys = @($pe.PSObject.Properties | ForEach-Object { $_.Name })
    $pePlaceholders = @($peKeys | Where-Object { $k = $_; @(@($pe.$k) | Where-Object { $_ -is [string] -and $_ -match '^<.+>$' }).Count -gt 0 })
    $peAccepted = @($pePlaceholders | Where-Object { $_ -ne 'computerName' -and (Test-LabParameterValue -Kind $script:CgParameterKinds[$_] -Value $pe.$_) })
    $peTimeServer = [string]$pe.timeServer
    $peRaw = [string](Get-LabParameterRefusal -Parameters $pe -MarkRole 'PE' -MachineName 'CG-PE')
    $pe.computerName = 'CG-PE'
    $peNamed = [string](Get-LabParameterRefusal -Parameters $pe -MarkRole 'PE' -MachineName 'CG-PE')
    foreach ($k in $pePlaceholders) { if ($k -ne 'computerName') { $pe.$k = $ex.$k } }
    $peFilled = [string](Get-LabParameterRefusal -Parameters $pe -MarkRole 'PE' -MachineName 'CG-PE' -Require @($notFiles | Where-Object { $peKeys -ccontains $_ }))
    [ordered]@{
      exampleKeys   = @($ex.PSObject.Properties | ForEach-Object { $_.Name })
      knownKeys     = $known
      exampleForms  = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'V-11' -MachineName 'CG-V11' -Require $notFiles)
      peKeys        = $peKeys
      pePlaceholders = $pePlaceholders
      peAccepted    = $peAccepted
      peRaw         = $peRaw
      peNamed       = $peNamed
      peFilled      = $peFilled
      peTimeServer  = $peTimeServer
      fileRequired  = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'V-11' -MachineName 'CG-V11' -Require 'setupSource')
      otherRole     = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'PE' -MachineName 'CG-V11')
      otherPc       = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'V-11' -MachineName 'CG-V10')
      lacks         = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11"}') -MarkRole 'V-11' -MachineName 'CG-V11' -Require $script:CgBaseKeys)
      portText      = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","enrollPort":"8444"}') -MarkRole 'V-11' -MachineName 'CG-V11')
      fingerprint   = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","fingerprints":["sha256:ABC"]}') -MarkRole 'V-11' -MachineName 'CG-V11')
      spaceDir      = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","inputsDir":"C:\\\\Cyber Guard"}') -MarkRole 'V-11' -MachineName 'CG-V11')
      otherFolders  = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","setupPath":"x"}') -MarkRole 'V-11' -MachineName 'CG-V11')
      notObject     = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '[1]') -MarkRole 'V-11' -MachineName 'CG-V11')
    }`, { CG_T_EXAMPLE: example, CG_T_EXAMPLE_PE: examplePe });
  // The example holds every key the scripts read, and no other.
  assert.deepEqual([...cases.exampleKeys].sort(), [...cases.knownKeys].sort());
  assert.equal(cases.exampleForms, '');
  // PE's example, for the lab of 2026-12-20: every key but otherCaSource (E5's anchor step, which
  // refuses on PE), and a time server that is not DC's. What the plan fixes is a value; what PE,
  // its preparation checks or the build gives is an angle-bracket placeholder, which the guard
  // refuses: the file as it stands names another machine, and with PE's name alone a placeholder
  // is of the wrong form. With each placeholder replaced by a value of its form, it passes.
  assert.deepEqual([...cases.peKeys].sort(), cases.knownKeys.filter((key) => key !== 'otherCaSource').sort());
  const fixed = ['role', 'evidenceRoot', 'timeServer', 'inputsDir', 'custodyDir', 'server', 'enrollPort', 'heartbeatPort', 'version', 'olderVersion', 'probeHost', 'probePort'];
  assert.deepEqual([...cases.pePlaceholders].sort(), cases.peKeys.filter((key) => !fixed.includes(key)).sort());
  assert.match(cases.peRaw, /is another machine's: it names <PE's computer name/);
  assert.match(cases.peNamed, /is not a value of the form /);
  assert.equal(cases.peFilled, '');
  // editionId's form is 'text', any value that is not blank, so its placeholder passes the form
  // check alone; the run records the edition against the machine's (Save-LabMachine), and the
  // file's other placeholders refuse it until they are replaced.
  assert.deepEqual([...cases.peAccepted], ['editionId']);
  assert.equal(cases.peTimeServer, 'time.windows.com');
  assert.match(cases.fileRequired, /setupSource is not an absolute path of an existing file/);
  assert.match(cases.otherRole, /is another machine's: it names CG-V11 \(V-11\), and this machine is CG-V11 \(PE\)/);
  assert.match(cases.otherPc, /is another machine's/);
  assert.match(cases.lacks, /lacks editionId, which this run needs/);
  assert.match(cases.portText, /enrollPort is not a value of the form port/);
  assert.match(cases.fingerprint, /fingerprints is not a value of the form fingerprints/);
  assert.match(cases.spaceDir, /inputsDir is not a value of the form directory/);
  // Another folder's key (../policy/) is neither read nor refused.
  assert.equal(cases.otherFolders, '');
  assert.match(cases.notObject, /is not a JSON object/);
});

test('the command key: its form, its id, and every installation given it', { skip: !windows }, () => {
  const bytes = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 37 + 251) % 256));
  const key = bytes.toString('base64url');
  assert.match(key, /[-_]/, 'a key with base64url\'s own characters');
  const cases = psJson(`
    $forms = @(foreach ($value in @($env:CG_T_KEY, ($env:CG_T_KEY + '='), $env:CG_T_KEY.Substring(1), ($env:CG_T_KEY.Substring(0, 42) + 'B'), 'none', '')) {
      Test-LabParameterValue -Kind 'commandKey' -Value $value
    })
    $script:Lab = [pscustomobject]@{ DryRun = $true; Evidence = $null; Params = [pscustomobject]@{ commandKey = $env:CG_T_KEY } }
    $shown = { param($More) (@(Start-LabSetup -Setup 'C:/CyberGuardSetup/setup.exe' @More 6>&1 | ForEach-Object { "$_" }) -join ' ') }
    $with = & $shown @{ Bootstrap = 'C:/CyberGuardSetup/bootstrap.toml' }
    $upgrade = & $shown @{}
    $uninstall = & $shown @{ Action = 'uninstall' }
    $script:Lab.Params = [pscustomobject]@{ version = '0.10.1' }
    [ordered]@{ forms = $forms; id = Get-LabCommandKeyId $env:CG_T_KEY; with = $with; upgrade = $upgrade; uninstall = $uninstall; without = (& $shown @{}) }`, { CG_T_KEY: key });
  assert.deepEqual(cases.forms, [true, false, false, false, false, false]);
  assert.equal(cases.id, 'sha256:' + createHash('sha256').update(bytes).digest('hex'));
  assert.ok(cases.with.includes(` CG_BOOTSTRAP=C:/CyberGuardSetup/bootstrap.toml CG_COMMAND_KEY=${key}`), cases.with);
  assert.ok(cases.upgrade.trimEnd().endsWith(` CG_COMMAND_KEY=${key}`), cases.upgrade);
  assert.doesNotMatch(cases.uninstall, /CG_COMMAND_KEY/);
  assert.doesNotMatch(cases.without, /CG_COMMAND_KEY/);
  // No other script starts a setup by itself, so none can leave the key out.
  for (const name of readdirSync(here).filter((file) => file.endsWith('.ps1') && file !== 'common.ps1' && file !== 'e4-wizard.ps1')) {
    assert.doesNotMatch(readFileSync(path.join(here, name), 'utf8'), /Start-Process [^\r\n]*[Ss]etup/, name);
  }
});

test('an enrollment token of another length is refused before the run, and its characters are not said', { skip: !windows }, () => {
  const cases = psJson(`
    $why = { param($Text) $typed = New-Object System.Security.SecureString; foreach ($c in $Text.ToCharArray()) { $typed.AppendChar($c) }; Get-LabTokenRefusal $typed }
    [ordered]@{ none = Get-LabTokenRefusal $null; empty = & $why ''; pasted = & $why ([string][char]22); cut = & $why ('Q' * 42); whole = & $why ('Q' * 43); twice = & $why ('Q' * 86) }`);
  assert.equal(cases.none, 'no enrollment token was typed');
  assert.equal(cases.empty, 'no enrollment token was typed');
  assert.match(cases.pasted, /^what was typed has 1 characters and an enrollment token has 43: paste it with the right mouse button/);
  assert.match(cases.cut, /has 42 characters/);
  assert.equal(cases.whole, '');
  assert.match(cases.twice, /has 86 characters/);
  assert.doesNotMatch(cases.cut + cases.twice, /Q/);
});

test('an installation whose setup failed stops the runbook with 1, its readings kept', { skip: !windows }, () => {
  const install = (exitCode) => psJson(`
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_SCRIPT, [ref]$null, [ref]$null)
    $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Invoke-Install' })
    . ([scriptblock]::Create($found[0].Extent.Text))
    $did = New-Object System.Collections.Generic.List[string]
    foreach ($name in 'Save-LabMachine', 'Invoke-LabNative', 'Initialize-LabInputs', 'Get-LabEnrollmentToken', 'Copy-LabInput', 'Save-LabBuild', 'New-LabBootstrap', 'Remove-LabBootstrap', 'Write-LabLog') { Set-Item -Path "function:$name" -Value { } }
    function Get-SetupPath { 'C:/CyberGuardSetup/setup.exe' }
    function Start-LabSetup { [pscustomobject]@{ ExitCode = [int]$env:CG_T_EXIT; Hex = '' } }
    function Add-LabResult { param($Name, $Observed, $Expected, $Note) $did.Add("$Name=$Observed") }
    function Invoke-Check { param($SinceUtc, $Name) $did.Add($Name) }
    function Exit-Lab { param($Code, $Message) $did.Add("exit $Code $Message"); throw 'exit' }
    foreach ($name in 'TimeServer', 'SetupSource', 'SetupSha256', 'AnchorSource', 'Commit', 'Tree', 'Server', 'Fingerprint', 'CommandKey') { Set-Variable -Name $name -Value '' }
    $Dir = 'C:/CyberGuardSetup'; $Version = '0.10.0'
    try { Invoke-Install } catch { if ("$_" -ne 'exit') { throw } }
    [ordered]@{ did = @($did) }`, { CG_T_SCRIPT: path.join(here, 'e2-runbook.ps1'), CG_T_EXIT: String(exitCode) }).did;
  assert.deepEqual(install(24), ['setup exit code=24', 'after-install', 'exit 1 the runbook stops: the setup ended with 24, and the agent is not installed']);
  assert.deepEqual(install(0), ['setup exit code=0', 'after-install']);
  assert.deepEqual(install(3010), ['setup exit code=3010', 'after-install']);
});

test('-Older installs the older of the two builds the one parameter file names', { skip: !windows }, () => {
  // The script up to its first function: what it asks of the file, and the values its steps take.
  const read = (args) => psJson(`
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_SCRIPT, [ref]$null, [ref]$null)
    $Older = $false; $WithBootstrap = $false; $Generate = $false; $RevokedOnDashboard = $true; $ProbeFile = ''; $Text = ''; $Step = 'install'; $ParameterFile = ''; $DryRun = $true
    ${args}
    function Enter-Lab { param($Experiment, $Step, $Roles, $ParameterFile, $Require, [switch]$ReadToken, [switch]$DryRun, $Parameters, $Usage) $script:asked = @($Require); $script:why = "$(& $Usage)" }
    $script:Lab = [pscustomobject]@{ Params = (ConvertFrom-Json ([System.IO.File]::ReadAllText($env:CG_T_FILE))) }
    foreach ($statement in $ast.EndBlock.Statements) {
      if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) { break }
      if ($statement.Extent.Text -match '^(\. |\$ErrorActionPreference)') { continue }
      . ([scriptblock]::Create($statement.Extent.Text))
    }
    [ordered]@{ asked = $script:asked; why = $script:why; version = $Version; source = $SetupSource; sha256 = $SetupSha256; agent = "$AgentSha256" }`, { CG_T_SCRIPT: path.join(here, 'e2-runbook.ps1'), CG_T_FILE: example });
  const file = JSON.parse(readFileSync(example, 'utf8'));
  const newer = read('');
  assert.deepEqual([newer.version, newer.source, newer.sha256, newer.agent], [file.version, file.setupSource, file.setupSha256, file.agentSha256]);
  assert.ok(['version', 'setupSource', 'setupSha256', 'anchorSource', 'heartbeatPort'].every((key) => newer.asked.includes(key)), newer.asked.join());
  const older = read('$Older = $true');
  assert.deepEqual([older.version, older.source, older.sha256, older.agent, older.why], [file.olderVersion, file.olderSetupSource, file.olderSetupSha256, '', '']);
  assert.ok(['olderVersion', 'olderSetupSource', 'olderSetupSha256', 'anchorSource', 'heartbeatPort'].every((key) => older.asked.includes(key)), older.asked.join());
  assert.ok(!older.asked.some((key) => ['version', 'setupSource', 'setupSha256'].includes(key)), older.asked.join());
  assert.match(read("$Older = $true; $Step = 'upgrade'").why, /-Older is not the upgrade step's/);
});

test('an ETW session is read by its name, and one that is not there says so', { skip: !windows }, () => {
  const read = psJson(`
    Initialize-LabNative
    $none = [CgLab.Native]::QueryTrace('cg-lab-no-such-session')
    # The task settings the kit uses are ones this Windows knows; nothing is registered.
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -Priority 4 -WakeToRun:$true
    [ordered]@{ none = @($none); priority = $settings.Priority; wake = $settings.WakeToRun }`);
  // ERROR_WMI_INSTANCE_NOT_FOUND, as the agent's own query of a session that is not there.
  assert.deepEqual(read, { none: [4201, 0, 0, 0, 0], priority: 4, wake: true });
});

test('every script refuses on the development host, with the mark\'s reason, and changes nothing', { skip: !windows || existsSync(markPath) }, () => {
  const scripts = readdirSync(here).filter((name) => name.endsWith('.ps1') && name !== 'common.ps1' && name !== 'e3-evaluate.ps1');
  assert.ok(scripts.length >= 11, scripts.join(','));
  for (const name of scripts) {
    const run = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(here, name), '-ParameterFile', example, '-DryRun'], { encoding: 'utf8', timeout: 120000 });
    assert.equal(run.status, 2, `${name}: ${run.stdout} ${run.stderr}`);
    const lines = run.stderr.trim().split(/\r?\n/);
    assert.equal(lines.length, 1, `${name}: ${run.stderr}`);
    assert.match(lines[0], /: refused: the lab mark C:.cg-lab.lab-host\.json is absent: this is not a marked lab host$/, name);
    assert.equal(run.stdout.trim(), '', `${name} printed ${run.stdout}`);
  }
  assert.equal(existsSync(markPath), false);
});

test('e3-evaluate reads a run folder and S\'s agents for the host, and writes nothing', { skip: !windows }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-e3-'));
  try {
    const evidence = path.join(dir, 'system-run');
    mkdirSync(path.join(evidence, 'burn'), { recursive: true });
    mkdirSync(path.join(evidence, 'system'), { recursive: true });
    writeFileSync(path.join(evidence, 'machine.json'), JSON.stringify({ utcOffsetMinutes: 0 }));
    writeFileSync(path.join(evidence, 'setup-e3.json'), JSON.stringify({ exitCode: 0 }));
    writeFileSync(path.join(evidence, 'clock-offset.json'), JSON.stringify({ offsetMs: 0, delayMs: 2 }));
    writeFileSync(path.join(evidence, 'burn', 'CyberGuard_e3.log'), '[0A1C:0B2D][2026-12-16T10:00:00]i301: Applying execute package: Configure, action: Install\n');
    const line = (time, message, fields = {}) => JSON.stringify({ timestamp: time, level: 'INFO', fields: { message, ...fields } });
    writeFileSync(path.join(evidence, 'agent-log.jsonl'), [
      line('2026-12-16T10:00:05.000Z', 'agent starting'),
      line('2026-12-16T10:00:06.000Z', 'ETW session opened'),
      line('2026-12-16T10:00:06.500Z', 'Security log subscription opened'),
      line('2026-12-16T10:00:08.000Z', 'enrollment response received', { agent_id: 'a1' }),
      line('2026-12-16T10:00:19.000Z', 'signed heartbeat sent', { response_status: 200 }),
    ].join('\n') + '\n');
    writeFileSync(path.join(evidence, 'system', 'identity-e3.json'), JSON.stringify({ items: [{ path: 'C:\\ProgramData\\CyberGuard\\agent\\identity', exists: true, sddl: 'O:SYD:P(A;OICI;FA;;;SY)' }] }));
    const ingest = path.join(dir, 'ingest.log');
    const pino = Date.parse('2026-12-16T10:00:20.000Z');
    writeFileSync(ingest, [
      `ingest-1  | 2026-12-16T10:00:09.000000000Z {"level":30,"time":${pino - 11000},"msg":"enroll succeeded","agent_id":"a1"}`,
      `ingest-1  | 2026-12-16T10:00:20.000000000Z {"level":30,"time":${pino},"msg":"heartbeat accepted","agent_id":"a1","sequence_number":1}`,
    ].join('\n') + '\n');
    const evaluation = path.join(dir, 'evaluation.txt');
    writeFileSync(evaluation, 'summary: agent=a1 agents_for_host=1 within_60s=yes\n');
    const before = readdirSync(evidence).sort();
    const run = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(here, 'e3-evaluate.ps1'), '-Evidence', evidence, '-IngestLog', ingest, '-ServerEvaluation', evaluation, '-ServerOffsetMs', '0'], { encoding: 'utf8', timeout: 120000 });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /E3 PASS: M1 20 s, M2 15 s, M3 14 s/);
    assert.match(run.stdout, /agents S lists for the host 1; identity SY alone/);
    assert.deepEqual(readdirSync(evidence).sort(), before);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('E5 reads the agent service SCM entries alone; E6 takes -Steps as one string', () => {
  const e5 = readFileSync(path.join(here, 'e5-crash.ps1'), 'utf8');
  const raw = e5.match(/Get-LabEvents -LogName 'System' -ProviderName 'Service Control Manager'/g) ?? [];
  assert.equal(raw.length, 1, 'only Get-AgentScmEvents reads the service control manager');
  assert.equal((e5.match(/Get-AgentScmEvents -Id /g) ?? []).length, 3, 'the kills, reset and permanent-failure readings filter');
  assert.match(e5, /Where-Object \{ \$names -contains @\(\$_\.properties\)\[0\] \}/);
  const e6 = readFileSync(path.join(here, 'e6-ladder.ps1'), 'utf8');
  assert.doesNotMatch(e6, /ValidateSet\('reboot'/, 'no ValidateSet that a -File comma list fails');
  assert.match(e6, /"\$_" -split ','/);
  assert.match(e6, /if \(\$UnknownSteps\) \{/);
});

// The readings below need no lab: pure functions of common.ps1 and one of e6-ladder.ps1, given
// fixtures through the environment, and checks of the scripts' text.
test('a required name that is null or empty is no key; one the file lacks still refuses', { skip: !windows }, () => {
  const cases = psJson(`
    $p = ConvertFrom-Json $env:CG_T_PARAMETERS
    [ordered]@{
      none  = [string](Get-LabParameterRefusal -Parameters $p -MarkRole 'PE' -MachineName 'CG-PE' -Require $null)
      empty = [string](Get-LabParameterRefusal -Parameters $p -MarkRole 'PE' -MachineName 'CG-PE' -Require @(''))
      mixed = [string](Get-LabParameterRefusal -Parameters $p -MarkRole 'PE' -MachineName 'CG-PE' -Require (@('computerName') + @($null)))
      named = [string](Get-LabParameterRefusal -Parameters $p -MarkRole 'PE' -MachineName 'CG-PE' -Require @('', 'commit'))
    }`, { CG_T_PARAMETERS: JSON.stringify({ computerName: 'CG-PE', role: 'PE' }) });
  assert.equal(cases.none, '');
  assert.equal(cases.empty, '');
  assert.equal(cases.mixed, '');
  assert.match(cases.named, /lacks commit, which this run needs/);
});

test('two readings are the same only when both are there and equal, letter case included', { skip: !windows }, () => {
  const cases = psJson(`
    $id = $env:CG_T_ID
    [ordered]@{
      equal       = Test-LabSame $id "$id"
      bothNull    = Test-LabSame $null $null
      bothEmpty   = Test-LabSame '' ''
      nullEmpty   = Test-LabSame $null ''
      leftAbsent  = Test-LabSame $null $id
      rightAbsent = Test-LabSame $id $null
      letterCase  = Test-LabSame $id $id.ToUpperInvariant()
      other       = Test-LabSame $id ($id + '0')
    }`, { CG_T_ID: '01a296b5-1111-7222-8333-abcdefabcdef' });
  assert.deepEqual(cases, {
    equal: true,
    bothNull: false,
    bothEmpty: false,
    nullEmpty: false,
    leftAbsent: false,
    rightAbsent: false,
    letterCase: false,
    other: false,
  });
});

// Each comparison of an agent's identity, fingerprint or certificate, where two failed readings
// must not pass as "kept", goes through Test-LabSame: no -eq or -ne has one as an operand.
test('E2, E5 and E6 compare the agent\'s identity with Test-LabSame alone', () => {
  const name = String.raw`(?:agent[._]?id|\w*fingerprint|certSha256)`;
  const bare = new RegExp(
    String.raw`(?:Read-AgentId\b[^()]*\)|${name}'?\)*|\$known(?:Id)?\)*)\s+-[ci]?(?:eq|ne)\b` +
      String.raw`|-[ci]?(?:eq|ne)\s+\(*(?:Read-AgentId\b|Get-Lab(?:Prop|Field) [^()]*'${name}'|\$[\w.]*\.${name}\b|\$known(?:Id)?\b)`,
    'gi');
  // What the three scripts held before, so that the expression is seen to match it, and the same
  // with -ceq or its sides exchanged; a process ID's comparison is not one of them.
  for (const before of [
    `((Get-LabProp (Get-LabProp $reading 'identity') 'agent_id') -eq (Get-LabField $ready 'agent.id'))`,
    `((Get-LabField $ready 'agent.id') -eq $known)`,
    `((Read-AgentId -Label "after-$Name") -eq $KnownId)`,
    `($after.agentId -eq (Get-LabProp $before 'agentId'))`,
    `($after.fingerprint -eq (Get-LabProp $before 'fingerprint'))`,
    `$($after.certSha256 -eq (Get-LabProp $before 'certSha256'))`,
    `($known -ceq (Read-AgentId -Label 'after'))`,
    `($id -ceq (Get-LabField $ready 'agent.id'))`,
    `($id -ne $after.agentId)`,
  ]) assert.notEqual(before.match(bare), null, before);
  assert.equal(`$now.ProcessId -ne $KnownPid -and $service.State -eq 'Running'`.match(bare), null);
  // The comparisons are still there: three in E2, two in E5, three in E6.
  for (const [script, compared] of [['e2-runbook.ps1', 3], ['e5-crash.ps1', 2], ['e6-ladder.ps1', 3]]) {
    const text = readFileSync(path.join(here, script), 'utf8');
    assert.deepEqual(text.match(bare) ?? [], [], script);
    assert.equal((text.match(/\(Test-LabSame /g) ?? []).length, compared, script);
  }
});

test('the agent\'s request timeout from its configuration\'s text', { skip: !windows }, () => {
  const texts = {
    absent: '[heartbeat]\ninterval_seconds = 30\n',
    empty: '',
    ninety: '[heartbeat]\r\ninterval_seconds = 30\r\nrequest_timeout_seconds = 90\r\n',
    indented: '[heartbeat]\n  request_timeout_seconds=58 # the stop\'s deadline\n',
    commented: '[heartbeat]\n# request_timeout_seconds = 90\n#request_timeout_seconds = 90\ninterval_seconds = 30\n',
    both: '[heartbeat]\n# request_timeout_seconds = 90\nrequest_timeout_seconds = 20\n',
  };
  const seconds = psJson(`
    $texts = ConvertFrom-Json $env:CG_T_TEXTS
    $seconds = [ordered]@{}
    foreach ($text in $texts.PSObject.Properties) { $seconds[$text.Name] = Get-LabRequestTimeout -Text $text.Value }
    $seconds`, { CG_T_TEXTS: JSON.stringify(texts) });
  assert.deepEqual(seconds, { absent: 10, empty: 10, ninety: 90, indented: 58, commented: 10, both: 20 });
});

test('Burn\'s log lines of an aborted wizard and a killed package are kept', { skip: !windows }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-burn-'));
  try {
    const kept = [
      '[1234:5678][2026-12-23T10:00:00]e000: Error 0x80070642: Bootstrapper application aborted during package process progress.',
      '[1234:5678][2026-12-23T10:00:01]i365: Skipping rollback of package: Preflight due to abandoning its process. Continuing...',
      '[1234:5678][2026-12-23T10:00:02]e000: Error 0x80070016: Process returned error: 0x16',
    ];
    const dropped = '[1234:5678][2026-12-23T09:59:59]i000: Setting string variable \'WixBundleName\' to value \'CyberGuard\'';
    const log = path.join(dir, 'CyberGuard_e4.log');
    writeFileSync(log, [dropped, ...kept, dropped].join('\r\n') + '\r\n');
    const result = psJson(`[ordered]@{ lines = @(Get-LabBurnLines -Path $env:CG_T_LOG) }`, { CG_T_LOG: log });
    assert.deepEqual(result.lines, kept);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The bootstrap file as New-LabBootstrap and install.md write it, with the five keys that
// agent/cg-setup/src/inputs.rs admits and requires; its token is made up.
test('the shape of a bootstrap file says what is wrong with it and holds none of its values', { skip: !windows }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-boot-'));
  try {
    const token = 'xQ7wR2vL9pZ4mK8yNtJ5hUgS3k';
    const host = 's-lab-server.example.test';
    const anchor = path.join(dir, 'server-ca.pem');
    writeFileSync(anchor, '-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n');
    const fingerprint = `sha256:${'0123456789abcdef'.repeat(4)}`;
    const good = [
      '[server]',
      `url = "https://${host}:8444"`,
      `heartbeat_url = "https://${host}:8443"`,
      `trust_anchor_path = '${anchor}'`,
      '',
      '[enrollment]',
      `token = "${token}"`,
      '',
      '[setup]',
      `trust_anchor_sha256 = ["${fingerprint}"]`,
      '',
    ].join('\n');
    const files = {
      good,
      crlf: good.replaceAll('\n', '\r\n'),
      byteOrderMark: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(good)]),
      lacksKey: good.replace(/^heartbeat_url = .*\n/m, ''),
      // A misspelt key, whose value is the token; the token on a line of its own, and as a key.
      unknownKey: good.replace(/^token = /m, 'tokne = '),
      tokenAlone: good.replace(/^token = .*$/m, () => token),
      tokenAsKey: good.replace(/^token = .*$/m, () => `${token} = "x"`),
      upperCase: good.replace(fingerprint, () => `sha256:${'0123456789ABCDEF'.repeat(4)}`),
      noPrefix: good.replace(fingerprint, () => fingerprint.slice('sha256:'.length)),
      oneOfTwo: good.replace(`"${fingerprint}"`, () => `"${fingerprint}", "sha256:0123"`),
      noAnchor: good.replace(anchor, () => path.join(dir, 'gone.pem')),
      relativeAnchor: good.replace(anchor, () => 'server-ca.pem'),
      utf16: Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(good, 'utf16le')]),
    };
    for (const [name, content] of Object.entries(files)) writeFileSync(path.join(dir, `${name}.toml`), content);
    const run = ps(`
      $shapes = [ordered]@{}
      foreach ($name in ($env:CG_T_NAMES -split ',')) { $shapes[$name] = Get-LabBootstrapShape -Path (Join-Path $env:CG_T_DIR "$name.toml") }
      $shapes | ConvertTo-Json -Depth 6 -Compress`, { CG_T_DIR: dir, CG_T_NAMES: [...Object.keys(files), 'absent'].join(',') });
    assert.equal(run.status, 0, run.stderr);

    // No value: no 6-character piece of the token, no label of the host, no folder or file name of
    // the anchor's path, no fingerprint.
    const values = [
      ...Array.from({ length: token.length - 5 }, (_, i) => token.slice(i, i + 6)),
      ...host.split('.'),
      '8444',
      ...dir.split(path.sep).slice(1),
      'server-ca',
      'gone.pem',
      fingerprint.slice('sha256:'.length, 'sha256:'.length + 12),
    ];
    for (const value of values) assert.ok(!run.stdout.toLowerCase().includes(value.toLowerCase()), value);

    const shapes = JSON.parse(run.stdout);
    const inputs = readFileSync(path.join(repository, 'agent', 'cg-setup', 'src', 'inputs.rs'), 'utf8');
    const admitted = [...inputs.match(/ADMITTED: \[&str; 5\] = \[([^\]]*)\]/)[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    assert.deepEqual(Object.keys(shapes.good.keys).sort(), admitted.sort());
    assert.deepEqual(shapes.good, {
      exists: true,
      length: Buffer.byteLength(good),
      utf8: true,
      byteOrderMark: false,
      keys: {
        'server.url': `https://${host}:8444`.length,
        'server.heartbeat_url': `https://${host}:8443`.length,
        'server.trust_anchor_path': anchor.length,
        'enrollment.token': token.length,
        'setup.trust_anchor_sha256': fingerprint.length + '[""]'.length,
      },
      otherKeys: 0,
      otherLines: 0,
      anchorAbsolute: true,
      anchorExists: true,
      anchorSha256: createHash('sha256').update(readFileSync(anchor)).digest('hex').toUpperCase(),
      fingerprints: 1,
      fingerprintsWellFormed: true,
    });
    assert.deepEqual(shapes.crlf, { ...shapes.good, length: files.crlf.length });
    assert.deepEqual(shapes.byteOrderMark, { ...shapes.good, length: shapes.good.length + 3, byteOrderMark: true });

    assert.deepEqual(Object.keys(shapes.lacksKey.keys).sort(), admitted.filter((key) => key !== 'server.heartbeat_url'));
    assert.equal(shapes.lacksKey.otherKeys, 0);
    const noToken = admitted.filter((key) => key !== 'enrollment.token');
    for (const [name, otherKeys, otherLines] of [['unknownKey', 1, 0], ['tokenAlone', 0, 1], ['tokenAsKey', 1, 0]]) {
      assert.deepEqual(Object.keys(shapes[name].keys).sort(), noToken, name);
      assert.deepEqual([shapes[name].otherKeys, shapes[name].otherLines], [otherKeys, otherLines], name);
    }

    for (const name of ['upperCase', 'noPrefix']) {
      assert.deepEqual([shapes[name].fingerprints, shapes[name].fingerprintsWellFormed], [1, false], name);
    }
    assert.deepEqual([shapes.oneOfTwo.fingerprints, shapes.oneOfTwo.fingerprintsWellFormed], [2, false]);
    assert.deepEqual([shapes.noAnchor.anchorAbsolute, shapes.noAnchor.anchorExists, shapes.noAnchor.anchorSha256], [true, false, null]);
    assert.deepEqual([shapes.relativeAnchor.anchorAbsolute, shapes.relativeAnchor.anchorExists], [false, false]);

    assert.deepEqual([shapes.utf16.exists, shapes.utf16.utf8, shapes.utf16.length], [true, false, files.utf16.length]);
    assert.deepEqual(shapes.utf16.keys, {});
    assert.deepEqual([shapes.absent.exists, shapes.absent.length, shapes.absent.utf8], [false, null, null]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Bootstrap files whose shape must agree with what agent/cg-setup/src/inputs.rs does with them:
// it refuses a table it does not know, and reads TOML's comments and both kinds of string.
function shapesOf(texts) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-boot-'));
  try {
    for (const [name, text] of Object.entries(texts)) writeFileSync(path.join(dir, `${name}.toml`), text);
    return psJson(`
      $shapes = [ordered]@{}
      foreach ($name in ($env:CG_T_NAMES -split ',')) { $shapes[$name] = Get-LabBootstrapShape -Path (Join-Path $env:CG_T_DIR "$name.toml") }
      $shapes`, { CG_T_DIR: dir, CG_T_NAMES: Object.keys(texts).join(',') });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('the shape of a bootstrap file takes each key under its own table', { skip: !windows }, () => {
  const shapes = shapesOf({
    // [server] lacks its url, and a table the setup refuses holds one: the url is still missing.
    otherTable: '[server]\nheartbeat_url = "h"\n[other]\nurl = "x"\n[enrollment]\ntoken = "t"\n',
    // A header the setup reads, with a comment after it: the token is there.
    headerComment: '[server]\nurl = "u" # the enrollment\n[enrollment] # one token\ntoken = "t"\n',
  });
  assert.deepEqual(
    { otherTable: shapes.otherTable.keys, headerComment: shapes.headerComment.keys },
    { otherTable: { 'server.heartbeat_url': 1, 'enrollment.token': 1 }, headerComment: { 'server.url': 1, 'enrollment.token': 1 } });
  assert.deepEqual(
    [shapes.otherTable.otherKeys, shapes.otherTable.otherLines, shapes.headerComment.otherKeys, shapes.headerComment.otherLines],
    [1, 1, 0, 0]);
});

test('the shape of a bootstrap file calls well formed only fingerprints it read', { skip: !windows }, () => {
  const fingerprint = `sha256:${'0123456789abcdef'.repeat(4)}`;
  const shapes = shapesOf({
    // The setup refuses these three: an empty list, a value with no quotes, no list.
    empty: '[setup]\ntrust_anchor_sha256 = []\n',
    unquoted: `[setup]\ntrust_anchor_sha256 = [${fingerprint}]\n`,
    noList: `[setup]\ntrust_anchor_sha256 = "${fingerprint}"\n`,
    number: `[setup]\ntrust_anchor_sha256 = ["${fingerprint}", 5]\n`,
    hash: `[setup]\ntrust_anchor_sha256 = ["${fingerprint}", "sha256:0#1"]\n`,
    // And takes these.
    singleQuotes: `[setup]\ntrust_anchor_sha256 = ['${fingerprint}']\n`,
    comment: `[setup]\ntrust_anchor_sha256 = ["${fingerprint}", '${fingerprint}'] # "two" [of them]\n`,
    // This one it takes too, and a reading of single lines does not judge it.
    lines: `[setup]\ntrust_anchor_sha256 = [\n  "${fingerprint}",\n]\n`,
    linesHash: `[setup]\ntrust_anchor_sha256 = ["sha256:0#1", # one\n  "${fingerprint}"]\n`,
  });
  assert.deepEqual(
    Object.fromEntries(Object.entries(shapes).map(([name, shape]) => [name, [shape.fingerprints, shape.fingerprintsWellFormed]])),
    { empty: [0, false], unquoted: [0, false], noList: [0, false], number: [0, false], hash: [2, false], singleQuotes: [1, true], comment: [2, true], lines: [null, null], linesHash: [null, null] });
});

// It runs just before the setup: a line of blanks must not hold it.
test('the shape of a bootstrap file with padded lines is read at once', { skip: !windows }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-padded-'));
  try {
    const file = path.join(dir, 'bootstrap.toml');
    const blanks = ' '.repeat(1500);
    writeFileSync(file, `[${blanks}x\n[${blanks}server${blanks}]\nurl =${blanks}"u"${blanks}\n`);
    const read = psJson(`
      $watch = [System.Diagnostics.Stopwatch]::StartNew()
      $shape = Get-LabBootstrapShape -Path $env:CG_T_FILE
      [ordered]@{ seconds = $watch.Elapsed.TotalSeconds; url = $shape.keys['server.url']; otherLines = $shape.otherLines }`, { CG_T_FILE: file });
    assert.deepEqual([read.url, read.otherLines], [1, 1]);
    assert.ok(read.seconds < 5, `${read.seconds} s`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The setup's run as SYSTEM fires once: a reading beside it does not end it.
test('an anchor another process holds is unreadable in the shape, and ends nothing', { skip: !windows }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-held-'));
  try {
    const anchor = path.join(dir, 'server-ca.pem');
    const file = path.join(dir, 'bootstrap.toml');
    writeFileSync(anchor, 'anchor');
    writeFileSync(file, `[server]\ntrust_anchor_path = '${anchor}'\n[enrollment]\ntoken = "t"\n`);
    const shape = psJson(`
      $held = New-Object System.IO.FileStream($env:CG_T_ANCHOR, 'Open', 'Read', 'None')
      $shape = Get-LabBootstrapShape -Path $env:CG_T_FILE
      $held.Dispose()
      $shape`, { CG_T_ANCHOR: anchor, CG_T_FILE: file });
    assert.deepEqual([shape.anchorExists, shape.anchorSha256, shape.keys['enrollment.token']], [true, 'unreadable', 1]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Get-StallExpectation, taken out of e6-limits.ps1 as Get-StopSequence is below.
test('what E6 expects of a stalled final request follows from the agent\'s request timeout', { skip: !windows }, () => {
  const expected = psJson(`
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_LIMITS, [ref]$null, [ref]$null)
    $found = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-StallExpectation' }, $true))
    if ($found.Count -ne 1) { throw "e6-limits.ps1 defines Get-StallExpectation $($found.Count) times" }
    . ([scriptblock]::Create($found[0].Extent.Text))
    $byTimeout = [ordered]@{}
    foreach ($seconds in 10, 47, 48, 57, 58, 90) { $byTimeout["$seconds"] = Get-StallExpectation -RequestTimeout $seconds }
    $byTimeout`, { CG_T_LIMITS: path.join(here, 'e6-limits.ps1') });
  const expired = { state: ['Stopped,1066,12'], entry: [1003], expired: [true] };
  const ended = { state: ['Stopped,0,0'], entry: [1001], expired: [false] };
  const either = { state: ['Stopped,1066,12', 'Stopped,0,0'], entry: [1003, 1001], expired: [true, false] };
  assert.deepEqual(expected, { 10: ended, 47: ended, 48: either, 57: either, 58: expired, 90: expired });
});

// Get-StopSequence, taken out of e6-ladder.ps1 with PowerShell's parser (the script itself never
// runs), over lines in the agent's own form (tracing's JSON) and with its own messages.
test('E6 reads the stop from the agent\'s lines: whole, cut short, and without a signal line', { skip: !windows }, () => {
  const line = (time, message, fields = {}, target = 'cg_agent', level = 'INFO') => JSON.stringify({ timestamp: `2026-12-20T${time}Z`, level, fields: { message, ...fields }, target });
  const beat = (time, status, sequence) => line(time, 'signed heartbeat sent', { sequence_number: sequence, status, sent_at: `2026-12-20T${time}Z`, events_count: 12, body_size_bytes: 4096, response_status: 200, connection: 'kept' }, 'cg_agent::delivery');
  const earlier = beat('17:59:40.000000', 'Online', 40);
  const signal = line('18:00:03.000000', 'shutdown signal received', { signal: 'shutdown' });
  const closed = line('18:00:03.312500', 'ETW session closed', { session_name: 'CGAgent-KernelProcess' }, 'cg_agent::etw');
  const secondClosed = line('18:00:03.412500', 'ETW session closed', { session_name: 'CGAgent-KernelTrace' }, 'cg_agent::etw');
  const final = beat('18:00:03.700000', 'GoingOffline', 41);
  const stopping = line('18:00:03.751000', 'agent stopping', { uptime_seconds: 3600 });
  const nextBoot = line('18:01:30.000000', 'agent starting', { component: 'main' });
  const sequences = {
    whole: [earlier, signal, closed, secondClosed, final, stopping, nextBoot],
    // The final send before the capture's teardown: not the order SPEC-024 asks.
    disordered: [signal, beat('18:00:03.200000', 'GoingOffline', 41), closed, secondClosed, stopping],
    // The final send between the two sessions' closes: the teardown ends with the second.
    between: [signal, closed, beat('18:00:03.350000', 'GoingOffline', 41), secondClosed, stopping],
    // The event log and the disk gone before the agent's last line.
    cut: [earlier, signal, closed, secondClosed, nextBoot],
    // Stopped while it enrolled: no signal line.
    enrolling: [
      line('17:59:40.000000', 'enrollment starting', {}, 'cg_agent::enrollment'),
      line('17:59:58.000000', 'enrollment request sent', { attempt: 3, 'server.url': 'https://s.example.test:8444/v1/agents/enroll' }, 'cg_agent::enrollment'),
      line('18:00:01.500000', 'enrollment retry', { attempt: 3, backoff_ms: 4000, error: 'connection refused' }, 'cg_agent::enrollment', 'WARN'),
      nextBoot,
    ],
    // An idle agent, its last line older than the window, and no signal line.
    idle: [beat('17:59:20.000000', 'Online', 39), beat('17:59:50.000000', 'Online', 40), nextBoot],
    none: [],
  };
  // The messages the reading looks for, and those of the fixtures, are the agent's.
  const agentSource = path.join(repository, 'agent', 'cg-agent', 'src');
  const agent = readdirSync(agentSource, { recursive: true }).filter((file) => file.endsWith('.rs')).map((file) => readFileSync(path.join(agentSource, file), 'utf8')).join('\n');
  for (const text of new Set(Object.values(sequences).flat())) assert.ok(agent.includes(`"${JSON.parse(text).fields.message}"`), text);
  assert.match(readFileSync(path.join(agentSource, 'envelope.rs'), 'utf8'), /^\s+GoingOffline,$/m);

  const stops = psJson(`
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_E6, [ref]$tokens, [ref]$errors)
    $found = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-StopSequence' }, $true))
    if ($found.Count -ne 1) { throw "e6-ladder.ps1 defines Get-StopSequence $($found.Count) times" }
    . ([scriptblock]::Create($found[0].Extent.Text))
    $sequences = ConvertFrom-Json $env:CG_T_LINES
    $stops = [ordered]@{}
    foreach ($sequence in $sequences.PSObject.Properties) {
      $lines = @($sequence.Value | ForEach-Object { ConvertFrom-LabAgentLine -Line $_ -File 'agent.jsonl' })
      $stops[$sequence.Name] = Get-StopSequence -Lines $lines -After (ConvertFrom-LabUtc '2026-12-20T18:00:00Z') -Before (ConvertFrom-LabUtc '2026-12-20T18:01:10Z')
    }
    $stops`, { CG_T_E6: path.join(here, 'e6-ladder.ps1'), CG_T_LINES: JSON.stringify(sequences) });

  const at = (time) => `2026-12-20T${time}0Z`;
  assert.deepEqual(stops.whole, {
    signalUtc: at('18:00:03.000000'),
    etwClosedUtc: at('18:00:03.412500'),
    finalSendUtc: at('18:00:03.700000'),
    finalSendStatus: 200,
    undelivered: null,
    deadlineExpired: false,
    stoppingUtc: at('18:00:03.751000'),
    durationSeconds: 0.751,
    ordered: true,
    lastLineUtc: at('18:00:03.751000'),
    lastLineMessage: 'agent stopping',
    lines: [
      `${at('18:00:03.000000')} shutdown signal received`,
      `${at('18:00:03.312500')} ETW session closed`,
      `${at('18:00:03.412500')} ETW session closed`,
      `${at('18:00:03.700000')} signed heartbeat sent`,
      `${at('18:00:03.751000')} agent stopping`,
    ],
  });
  assert.equal(stops.disordered.ordered, false);
  assert.equal(stops.disordered.durationSeconds, 0.751);
  assert.equal(stops.between.etwClosedUtc, at('18:00:03.412500'));
  assert.equal(stops.between.ordered, false);

  // Without "agent stopping" there is no duration, whatever the last line's time.
  assert.equal(stops.cut.signalUtc, at('18:00:03.000000'));
  assert.equal(stops.cut.stoppingUtc, null);
  assert.equal(stops.cut.durationSeconds, null);
  assert.equal(stops.cut.ordered, null);
  assert.equal(stops.cut.lastLineUtc, at('18:00:03.412500'));
  assert.equal(stops.cut.lastLineMessage, 'ETW session closed');
  assert.equal(stops.cut.lines.length, 3);

  // Without the signal's line, the lines between the action (5 s before it) and the boot.
  assert.equal(stops.enrolling.signalUtc, null);
  assert.equal(stops.enrolling.durationSeconds, null);
  assert.equal(stops.enrolling.lastLineMessage, 'enrollment retry');
  assert.deepEqual(stops.enrolling.lines, [
    `${at('17:59:58.000000')} enrollment request sent`,
    `${at('18:00:01.500000')} enrollment retry`,
  ]);
  // Its last line is named although the window holds none.
  assert.deepEqual([stops.idle.lastLineUtc, stops.idle.lastLineMessage, stops.idle.lines], [at('17:59:50.000000'), 'signed heartbeat sent', []]);
  assert.deepEqual([stops.none.durationSeconds, stops.none.lastLineUtc, stops.none.lastLineMessage, stops.none.lines], [null, null, null, []]);
});

// Every PowerShell script of the kit, the other folders' included (../README.md, *Checks before
// they land*): Windows PowerShell 5.1 reads a file without a BOM in the machine's code page, so
// one that is not ASCII reads differently from one machine to another.
const labRoot = path.join(here, '..');
const labScripts = readdirSync(labRoot, { recursive: true }).filter((name) => name.endsWith('.ps1')).sort();

// SPEC-021 §Operational §1 and §8: the agent runs two sessions, and the kit reads both by the names
// the agent gives them.
test('the kit names the agent\'s two ETW sessions, and reads each apart', { skip: !windows }, () => {
  const source = readFileSync(path.join(repository, 'agent', 'cg-agent', 'src', 'etw', 'mod.rs'), 'utf8');
  const names = ['SESSION_NAME', 'KERNEL_TRACE_SESSION_NAME'].map((constant) => new RegExp(`^pub const ${constant}: &str = "([^"]+)";$`, 'm').exec(source)?.[1]);
  assert.deepEqual(names, ['CGAgent-KernelProcess', 'CGAgent-KernelTrace']);
  const read = psJson(`
    function Get-EtwTraceSession { param($Name, $ErrorAction) if ($Name -eq 'CGAgent-KernelProcess') { [pscustomobject]@{ Name = $Name } } }
    function Invoke-LabNative { param($Name, $FilePath, $Arguments) $script:asked += "$FilePath $Arguments"; [pscustomobject]@{ ExitCode = $(if ($Arguments -match 'KernelProcess') { 0 } else { -2144337918 }) } }
    $script:asked = @()
    $sessions = Test-LabEtwSession
    [ordered]@{ names = @($script:CgSession); sessions = $sessions; asked = @($script:asked) }`);
  assert.deepEqual(read.names, names);
  assert.deepEqual(read.sessions, {
    'CGAgent-KernelProcess': { getEtwTraceSession: true, logmanExit: 0 },
    'CGAgent-KernelTrace': { getEtwTraceSession: false, logmanExit: -2144337918 },
  });
  assert.deepEqual(read.asked, names.map((name) => `logman.exe query ${name} -ets`));
  // Every reading of a session is a result of each: none is left out of E2, E5 or E6.
  for (const file of ['e2-runbook.ps1', 'e5-crash.ps1', 'e6-limits.ps1']) {
    const script = readFileSync(path.join(here, file), 'utf8');
    assert.equal(script.split('Test-LabEtwSession').length, 2, file);
    assert.match(script, /foreach \(\$session in \$script:CgSession\) \{\r\n[^\r\n]*Add-LabResult [^\r\n]*\$session[^\r\n]*\$etw\[\$session\]\['logmanExit'\]/, file);
  }
});

test('every PowerShell script of the kit is ASCII with CRLF line endings alone', () => {
  assert.ok(labScripts.length >= 24, labScripts.join(','));
  for (const name of labScripts) {
    const bytes = readFileSync(path.join(labRoot, name));
    assert.equal(bytes.findIndex((byte) => byte > 0x7f), -1, `${name} is not ASCII`);
    assert.doesNotMatch(bytes.toString('latin1'), /(?<!\r)\n|\r(?!\n)/, `${name} has a line ending other than CRLF`);
  }
});

test('every PowerShell script of the kit parses with Windows PowerShell\'s parser', { skip: !windows }, () => {
  const parsed = psJson(`
    $files = [ordered]@{}
    foreach ($name in ($env:CG_T_SCRIPTS -split ',')) {
      $tokens = $null; $errors = $null
      [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $env:CG_T_ROOT $name), [ref]$tokens, [ref]$errors)
      $files[$name] = @($errors | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.ErrorId)" })
    }
    $files`, { CG_T_ROOT: labRoot, CG_T_SCRIPTS: labScripts.join(',') });
  assert.deepEqual(parsed, Object.fromEntries(labScripts.map((name) => [name, []])));
});
