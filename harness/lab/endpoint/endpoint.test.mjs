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
import { existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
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
