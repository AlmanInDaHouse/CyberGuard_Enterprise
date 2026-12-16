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
import { existsSync, mkdtempSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const common = path.join(here, 'common.ps1');
const example = path.join(here, 'lab-params.example.json');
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
    $known = @($script:CgParameterKinds.Keys)
    $notFiles = @($known | Where-Object { $script:CgParameterKinds[$_] -ne 'file' })
    [ordered]@{
      exampleKeys   = @($ex.PSObject.Properties | ForEach-Object { $_.Name })
      knownKeys     = $known
      exampleForms  = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'V-11' -MachineName 'CG-V11' -Require $notFiles)
      fileRequired  = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'V-11' -MachineName 'CG-V11' -Require 'setupSource')
      otherRole     = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'PE' -MachineName 'CG-V11')
      otherPc       = [string](Get-LabParameterRefusal -Parameters $ex -MarkRole 'V-11' -MachineName 'CG-V10')
      lacks         = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11"}') -MarkRole 'V-11' -MachineName 'CG-V11' -Require $script:CgBaseKeys)
      portText      = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","enrollPort":"8444"}') -MarkRole 'V-11' -MachineName 'CG-V11')
      fingerprint   = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","fingerprints":["sha256:ABC"]}') -MarkRole 'V-11' -MachineName 'CG-V11')
      spaceDir      = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","inputsDir":"C:\\\\Cyber Guard"}') -MarkRole 'V-11' -MachineName 'CG-V11')
      otherFolders  = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '{"computerName":"CG-V11","role":"V-11","setupPath":"x"}') -MarkRole 'V-11' -MachineName 'CG-V11')
      notObject     = [string](Get-LabParameterRefusal -Parameters (ConvertFrom-Json '[1]') -MarkRole 'V-11' -MachineName 'CG-V11')
    }`, { CG_T_EXAMPLE: example });
  // The example holds every key the scripts read, and no other.
  assert.deepEqual([...cases.exampleKeys].sort(), [...cases.knownKeys].sort());
  assert.equal(cases.exampleForms, '');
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
