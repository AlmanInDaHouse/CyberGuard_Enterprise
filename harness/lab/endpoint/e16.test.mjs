// What e16-goodbyes.ps1 reads and in what order it goes, tested on the development host with made-up
// logs and entries. Its functions are taken out of the script with PowerShell's parser; the script
// never runs past its guard, and what takes a computer away (Invoke-Act, the tasks, the adapters,
// the registry) is replaced or never loaded. Windows alone; CI does not run it.
//
//   node --test harness/lab/endpoint/e16.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repository = path.join(here, '..', '..', '..');
const script = path.join(here, 'e16-goodbyes.ps1');
const skip = process.platform !== 'win32';

// Runs PowerShell with common.ps1, the script's tables and the functions named, and nothing else
// of it; returns the JSON it prints last.
function run(functions, body, env = {}) {
  const command = `
    $ErrorActionPreference = 'Stop'
    . $env:CG_T_COMMON
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_SCRIPT, [ref]$null, [ref]$null)
    foreach ($name in 'ByHand', 'Off5', 'Off0', 'Alone', 'Wakes', 'Known', 'WakeTask', 'Failures', 'SettleSeconds') {
      $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq ('$' + $name) })
      if ($found.Count -ne 1) { throw "the script assigns $name $($found.Count) times" }
      . ([scriptblock]::Create($found[0].Extent.Text))
    }
    foreach ($name in @($env:CG_T_FUNCTIONS -split ',' | Where-Object { $_ })) {
      $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
      if ($found.Count -ne 1) { throw "the script defines $name $($found.Count) times" }
      . ([scriptblock]::Create($found[0].Extent.Text))
    }
    ${body}`;
  const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command], {
    encoding: 'utf8',
    env: { ...process.env, CG_T_COMMON: path.join(here, 'common.ps1'), CG_T_SCRIPT: script, CG_T_FUNCTIONS: functions.join(','), ...env },
    timeout: 55000,
  });
  assert.equal(child.status, 0, child.stdout + child.stderr);
  return JSON.parse(child.stdout.trim().split(/\r?\n/).at(-1));
}

test('each mode refuses on the development host before it does anything', { skip: skip || existsSync('C:/cg-lab/lab-host.json') }, () => {
  for (const mode of ['Arm', 'Run', 'Restore']) {
    const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script, '-ParameterFile', path.join(here, 'lab-params.example.pe.json'), '-Mode', mode, '-DryRun'], { encoding: 'utf8', timeout: 55000 });
    assert.equal(child.status, 2, child.stdout + child.stderr);
    assert.match(child.stderr, /^e16 (arm|run|restore): refused: the lab mark .* is absent/);
  }
});

test('the leavings are the contracts\' own, and seven of them need the power button', { skip }, () => {
  const known = run([], '$Known | ConvertTo-Json -Depth 4 -Compress');
  // SPEC-036's E16, but the lid and Modern Standby, which PE has not; install_ac_020's three, with
  // the server up and unreachable, the Start menu's with fast startup on and off.
  const names = Object.keys(known);
  assert.deepEqual([...names].sort(), [
    'hibernate', 'kill', 'network', 'offline-restart', 'offline-shutdown-s', 'offline-start-fast', 'offline-start-full', 'power-cut',
    'restart', 'sc-stop', 'shutdown-s', 'sleep', 'start-fast', 'start-full', 'upgrade',
  ]);
  assert.deepEqual(names.filter((name) => /press the power button, sign in/.test(known[name].say)),
    ['start-fast', 'start-full', 'shutdown-s', 'power-cut', 'offline-shutdown-s', 'offline-start-fast', 'offline-start-full']);
  // The server is asked for once and given back once.
  const offline = names.map((name) => name.startsWith('offline-'));
  assert.equal(offline.lastIndexOf(true) - offline.indexOf(true) + 1, 4);
  for (const name of names) {
    assert.doesNotMatch(known[name].say, /[\r\n]|\{2\}/, name);
    // Microsoft documents what a service is told at a fast-startup shutdown nowhere: no verdict.
    assert.equal('told' in known[name], !name.endsWith('start-fast'), name);
  }
});

// A line of the agent's log, an entry of Windows, and times of one day.
const at = (time) => `2026-12-27T${time}Z`;
const line = (time, message, fields = {}) => JSON.stringify({ timestamp: at(time), level: 'INFO', fields: { message, ...fields }, target: 'cg_agent' });
const beat = (time, sent, sequence, status = 'Online') => line(time, 'signed heartbeat sent', { sequence_number: sequence, status, sent_at: at(sent), events_count: 3, response_status: 200 });
const retry = (time, sequence, error) => line(time, 'secure heartbeat retry', { sequence_number: sequence, events_count: 0, attempt: 1, backoff_ms: 1000, error });
const entry = (time, provider, id, properties = []) => ({ timeUtc: at(time), provider, id, properties });
const local = (time) => {
  const t = new Date(at(time));
  const two = (n) => String(n).padStart(2, '0');
  return `${two(t.getMonth() + 1)}/${two(t.getDate())}/${t.getFullYear()} ${two(t.getHours())}:${two(t.getMinutes())}:${two(t.getSeconds())}`;
};
const boot = (time, type) => entry(time, 'Microsoft-Windows-Kernel-Boot', 27, [type]);
const woke = (logged, slept, wake, type, context = '') => entry(logged, 'Microsoft-Windows-Power-Troubleshooter', 1, [local(slept), local(wake), '803', '1207', '1203', '752', '0', '0', '0', '1', '4', '4', type, '0', '', '0', '0', '0', '', context, '21']);
const ordered = (time, by) => entry(time, 'User32', 1074, [by, 'CG-PE', 'Other', '0x0', 'Power off', '', 'CG-PE\\labadmin']);
const started = [line('10:08:00.000', 'agent starting'), retry('10:08:01.000', 1, 'connect: no route'), beat('10:08:05.100', '10:08:05.000', 2)];
const old = { atUtc: at('10:00:00.000'), state: 'Running', processId: 4000, processStartUtc: at('09:00:00.000'), lastSequence: 40, lastSequenceUtc: at('09:59:50.100') };
const fresh = { atUtc: at('10:09:00.000'), state: 'Running', processId: 900, processStartUtc: at('10:07:59.000') };
const same = { ...old, atUtc: at('10:09:00.000') };
const earlier = beat('09:59:50.100', '09:59:50.000', 40);
const stop = (control, end) => [line('10:01:00.000', 'service stop requested', { control }), line('10:01:00.010', 'shutdown signal received'), line('10:01:00.300', 'final request', { sequence_number: 41, events_count: 3 }), ...end];
const clean = [beat('10:01:00.400', '10:01:00.300', 41, 'GoingOffline'), line('10:01:00.410', 'agent stopping'), line('10:01:00.420', 'cg-agent: the service stopped cleanly; events not delivered: 0')];

const cases = {
  'start-full': {
    lines: [earlier, ...stop('preshutdown', clean), ...started],
    windows: [ordered('10:00:59.000', 'StartMenuExperienceHost.exe'), entry('10:01:04.000', 'Microsoft-Windows-Kernel-General', 13), boot('10:07:40.000', '0')],
    agent: fresh,
  },
  // Told of a suspend: the request leaves and is answered before the hibernation; the resume's
  // first lines carry the time before it.
  'start-fast': {
    lines: [earlier, line('10:01:01.000', 'the computer is going to sleep'), beat('10:01:01.200', '10:01:01.100', 41), line('10:01:03.000', 'the computer is awake'), beat('10:08:05.100', '10:08:05.000', 42)],
    windows: [ordered('10:00:59.000', 'StartMenuExperienceHost.exe'), entry('10:01:01.500', 'Microsoft-Windows-Kernel-Power', 42, ['5']), boot('10:07:40.000', '1')],
    agent: same,
  },
  // Told, and the log has no request of the suspend's: the first one after it was sent at the return.
  'start-fast#late': {
    lines: [earlier, line('10:01:01.000', 'the computer is going to sleep'), line('10:01:03.000', 'the computer is awake'), beat('10:08:05.100', '10:08:05.000', 41)],
    windows: [ordered('10:00:59.000', 'StartMenuExperienceHost.exe'), entry('10:01:01.500', 'Microsoft-Windows-Kernel-Power', 42, ['5']), boot('10:07:40.000', '1')],
    agent: same,
  },
  // Told of nothing: the next request comes after the return.
  'offline-start-fast': {
    lines: [earlier, retry('10:08:01.000', 41, 'request timed out')],
    windows: [ordered('10:00:59.000', 'StartMenuExperienceHost.exe'), entry('10:01:01.500', 'Microsoft-Windows-Kernel-Power', 42, ['5']), boot('10:07:40.000', '1')],
    agent: same,
  },
  // The suspend's answer is read after the return, and the timer woke it.
  sleep: {
    lines: [earlier, line('10:01:01.000', 'the computer is going to sleep'), line('10:01:03.000', 'the computer is awake'), beat('10:07:01.000', '10:01:01.100', 41), beat('10:07:09.100', '10:07:09.000', 42)],
    windows: [entry('10:01:00.900', 'Microsoft-Windows-Kernel-Power', 187, ['1', 'powershell.exe', '2', '2']), entry('10:01:01.500', 'Microsoft-Windows-Kernel-Power', 42, ['4']), woke('10:07:01.000', '10:01:01.000', '10:07:00.000', '6', 'NT TASK\\CG-Lab-E16-Wake')],
    agent: same,
  },
  // A suspend whose request failed on the way back, and a person who pressed the button.
  hibernate: {
    lines: [earlier, line('10:01:01.000', 'the computer is going to sleep'), line('10:01:03.000', 'the computer is awake'), retry('10:12:01.000', 41, 'request timed out'), beat('10:12:09.100', '10:12:09.000', 41)],
    windows: [entry('10:01:01.500', 'Microsoft-Windows-Kernel-Power', 42, ['5']), boot('10:11:40.000', '2'), woke('10:12:00.000', '10:01:01.000', '10:11:55.000', '1')],
    agent: same,
  },
  'power-cut': { lines: [earlier, beat('10:00:20.100', '10:00:20.000', 41), ...started], windows: [boot('10:07:40.000', '0'), entry('10:07:41.000', 'Microsoft-Windows-Kernel-Power', 41)], agent: fresh },
  network: { lines: [earlier, retry('10:00:30.000', 41, 'connect: unreachable'), beat('10:06:35.100', '10:06:35.000', 41)], windows: [], agent: same },
  kill: { lines: [earlier, ...started], windows: [], agent: fresh },
  'sc-stop': { lines: [earlier, ...stop('stop', clean), ...started], windows: [], agent: fresh },
  // install_ac_020: the server never answers, and the stop's 8 seconds end in the final request.
  'offline-shutdown-s': {
    lines: [earlier, ...stop('preshutdown', [line('10:01:08.000', 'final request not delivered', { sequence_number: 41, elapsed_ms: 7700, error: 'request timed out' }), line('10:01:08.010', 'the stop deadline expired'), line('10:01:08.020', 'cg-agent: the service stop could not end within its 9 s deadline')]), line('10:08:00.000', 'agent starting'), retry('10:08:11.000', 1, 'request timed out')],
    windows: [ordered('10:00:59.000', 'shutdown.exe'), entry('10:01:12.000', 'Microsoft-Windows-Kernel-General', 13), boot('10:07:40.000', '0')],
    agent: fresh,
  },
  // Nothing in the log and nothing in Windows' entries.
  restart: { lines: [], windows: [], agent: { ...fresh, state: null, processId: 0, processStartUtc: null } },
};

test('each leaving is read from the agent\'s lines and Windows\' entries', { skip }, () => {
  // The lines are the agent's: each message is in its source.
  const source = path.join(repository, 'agent', 'cg-agent', 'src');
  const agent = readdirSync(source, { recursive: true }).filter((file) => file.endsWith('.rs')).map((file) => readFileSync(path.join(source, file), 'utf8')).join('\n');
  for (const text of new Set(Object.values(cases).flatMap((c) => c.lines.map((l) => JSON.parse(l).fields.message)))) {
    assert.ok(agent.includes(`"${text.split(/: | within/)[0]}`), text);
  }

  const { records, results } = run(['Test-Answered', 'Get-Leaving', 'Add-LeavingResults'], `
    $results = [ordered]@{}
    function Add-LabResult { param($Name, $Observed, [object[]]$Expected, $Note)
      $verdict = $null
      if ($PSBoundParameters.ContainsKey('Expected')) { $verdict = (@($Expected | ForEach-Object { "$_" }) -contains "$Observed") }
      $results[$Name] = $verdict }
    $records = [ordered]@{}
    foreach ($case in (ConvertFrom-Json $env:CG_T_CASES).PSObject.Properties) {
      $state = [pscustomobject]@{ before = $case.Value.before; actedUtc = '${at('10:00:10.000')}'; dueUtc = '${at('10:06:30.000')}'; returnUtc = '${at('10:08:30.000')}' }
      $lines = @($case.Value.lines | ForEach-Object { ConvertFrom-LabAgentLine -Line $_ -File 'agent.jsonl' })
      $name = $case.Name -replace '#.*', ''
      $records[$case.Name] = Get-Leaving -Name $name -State $state -Lines $lines -Windows $case.Value.windows -Entries @() -Agent $case.Value.agent
      if ($name -eq $case.Name) { Add-LeavingResults -Record $records[$name] -Plan $Known[$name] }
    }
    [ordered]@{ records = $records; results = $results } | ConvertTo-Json -Depth 8 -Compress`,
  { CG_T_CASES: JSON.stringify(Object.fromEntries(Object.entries(cases).map(([name, c]) => [name, { ...c, before: old }]))) });
  const utc = (time) => at(`${time}0000`);
  const failed = (name) => Object.entries(results).filter(([key, verdict]) => key.startsWith(`${name} `) && verdict === false).map(([key]) => key.slice(name.length + 1));

  const full = records['start-full'];
  assert.deepEqual(full.before, old);
  assert.deepEqual(full.order, { atUtc: utc('10:00:59.000'), by: 'User32 1074: StartMenuExperienceHost.exe' });
  assert.deepEqual(full.told, [{ what: 'preshutdown', atUtc: utc('10:01:00.000') }]);
  assert.deepEqual(full.finalRequest, { left: true, answered: true, sentUtc: at('10:01:00.300'), endUtc: utc('10:01:00.400'), sequence: 41, events: 3, status: 200, error: null });
  assert.deepEqual(full.seconds, { orderToAgentLastLine: 1.42, toldToAgentLastLine: 0.42, orderToWindowsEnd: 5 });
  assert.equal(full.windowsEnd.from, 'Microsoft-Windows-Kernel-General 13');
  assert.equal(full.return.sameProcess, false);
  assert.deepEqual([full.return.failedBefore, full.return.firstError], [1, 'connect: no route']);
  assert.deepEqual(full.return.firstAnswered, { sentUtc: at('10:08:05.000'), sequence: 2, said: 'Online', events: 3, status: 200 });
  assert.equal(full.awaySeconds, 424.7);
  assert.deepEqual(failed('start-full'), []);

  const fast = records['start-fast'];
  assert.deepEqual(fast.told.map((t) => t.what), ['suspend']);
  assert.deepEqual([fast.finalRequest.answered, fast.finalRequest.sequence, fast.return.firstAnswered.sequence], [true, 41, 42]);
  assert.deepEqual([fast.windowsEnd.from, fast.seconds.orderToWindowsEnd, fast.return.sameProcess, fast.return.bootType], ['Microsoft-Windows-Kernel-Power 42', 2.5, true, '1']);
  assert.deepEqual([fast.agentLastLine.atUtc, fast.seconds.toldToAgentLastLine], [utc('10:01:01.200'), 0.2]);
  assert.deepEqual(failed('start-fast'), []);
  const late = records['start-fast#late'];
  assert.deepEqual([late.finalRequest.left, late.finalRequest.answered, late.return.firstAnswered.sequence], [false, false, 41]);
  assert.equal(results['start-fast the service was told (no contract says)'], null);

  // Told of nothing, the request that failed after the return is the first one, not a goodbye.
  const silent = records['offline-start-fast'];
  assert.deepEqual([silent.told, silent.finalRequest.left, silent.finalRequest.answered], [[], false, false]);
  assert.deepEqual([silent.return.failedBefore, silent.return.firstError, silent.return.firstAnswered], [1, 'request timed out', null]);
  assert.deepEqual(failed('offline-start-fast'), []);

  const sleep = records.sleep;
  assert.deepEqual([sleep.finalRequest.left, sleep.finalRequest.answered, sleep.finalRequest.endUtc], [true, true, utc('10:07:01.000')]);
  assert.equal(sleep.agentLastLine.text, 'the computer is going to sleep');
  assert.equal(sleep.order.by, 'Microsoft-Windows-Kernel-Power 187: powershell.exe');
  assert.deepEqual([sleep.return.atUtc, sleep.return.wokeByTimer, sleep.return.firstAnswered.sequence, sleep.return.failedBefore], [utc('10:07:00.000'), true, 42, 0]);
  assert.deepEqual(failed('sleep'), []);

  // Its failure is known only after the return: whether it left is S's to say.
  const hibernate = records.hibernate;
  assert.deepEqual([hibernate.finalRequest.left, hibernate.finalRequest.answered, hibernate.finalRequest.error], [null, false, 'request timed out']);
  assert.deepEqual([hibernate.return.bootType, hibernate.return.wokeByTimer], ['2', false]);
  assert.deepEqual(failed('hibernate'), ['its last request was answered']);

  assert.deepEqual([records['power-cut'].told, records['power-cut'].finalRequest.left, records['power-cut'].agentLastLine.atUtc], [[], false, null]);
  assert.equal(records['power-cut'].awaySeconds, 465);
  assert.deepEqual(failed('power-cut'), []);
  assert.deepEqual([records.network.return.sameProcess, records.network.return.atUtc, records.network.return.firstAnswered.sequence], [true, utc('10:06:30.000'), 41]);
  assert.deepEqual(failed('network'), []);
  assert.deepEqual(failed('kill'), []);
  assert.deepEqual([records['sc-stop'].order.by, records['sc-stop'].told[0].what], ['the script', 'stop']);
  assert.deepEqual(failed('sc-stop'), []);

  const offline = records['offline-shutdown-s'];
  assert.deepEqual([offline.finalRequest.left, offline.finalRequest.answered, offline.finalRequest.error, offline.deadlineExpired], [true, false, 'request timed out', true]);
  assert.deepEqual(offline.seconds, { orderToAgentLastLine: 9.02, toldToAgentLastLine: 8.02, orderToWindowsEnd: 13 });
  assert.deepEqual(failed('offline-shutdown-s'), []);

  // A reading with no data is a failure, each of them.
  assert.deepEqual(failed('restart'), [
    'the service was told', 'its last request was answered', 'the stop ended within 9 s',
    'Windows started as this leaving asks (0 full, 1 fast startup, 2 hibernation)', 'the time it took was read', 'a request answered after the return',
  ]);
  // No reading that failed is left as an empty object, which a null of PowerShell's can become.
  assert.doesNotMatch(JSON.stringify(records), /:\{\}/);
});

// The ladder over a made-up computer: each shutdown and restart ends the process that runs it, as
// Windows does, and the next one goes on from the state on the disk.
test('the ladder goes through every leaving across restarts, and asks for the server once', { skip }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-e16-'));
  try {
    const result = run(['Read-State', 'Save-State', 'Show-Line', 'Show-Leaving', 'Test-Answered', 'Get-Leaving', 'Add-LeavingResults', 'Wait-Server', 'Test-Returned', 'Start-Leaving', 'Read-Leaving', 'Complete-Leaving', 'Invoke-Ladder'], `
      $Ladder = $env:CG_T_DIR; $StatePath = Join-Path $Ladder 'state.json'; $NowPath = Join-Path $Ladder 'now.txt'; $FastStartupKey = 'none'
      $script:Lab = [pscustomobject]@{ DryRun = $false; Evidence = $Ladder; Pending = @{}; Unwritten = @{} }
      $world = @{ pid = 100; start = [DateTime]::UtcNow; lines = @(); entries = @(); running = $true; admitted = $true; fast = @(); acts = @() }
      function Write-Host { }
      function Start-Sleep { param($Seconds) }
      function Write-VolumeCache { param($DriveLetter) }
      function Get-Process { param($Name, $ErrorAction) 'explorer' }
      function Set-ItemProperty { param($LiteralPath, $Name, $Type, $Value) $world.fast += $Value }
      function Save-LabEvents { param($Label, $SinceUtc) }
      function Get-LabEvents { param($LogName, $ProviderName, $Id, $SinceUtc) @{ events = @() } }
      function Enable-Adapters { param($Guids) }
      function Get-WindowsEntries { param($SinceUtc) $world.entries | Where-Object { (ConvertFrom-LabUtc $_['timeUtc']) -ge $SinceUtc } }
      function Get-LabService { [pscustomobject]@{ State = $(if ($world.running) { 'Running' } else { 'Stopped' }) } }
      function Start-LabService { Restart-Agent }
      function Get-AgentNow { [ordered]@{ atUtc = 'now'; state = (Get-LabService).State; processId = $world.pid; processStartUtc = Format-LabUtc $world.start } }
      function Add-Line { param($Message, $Fields = @{}) $Fields.message = $Message; $world.lines += [pscustomobject]@{ Time = [DateTime]::UtcNow; Message = $Message; Fields = $Fields } }
      function Send-Request { param($Status = 'Online')
        if ($world.admitted) { Add-Line 'signed heartbeat sent' @{ sequence_number = 1; status = $Status; sent_at = Format-LabUtc ([DateTime]::UtcNow); response_status = 200 } }
        elseif ($Status -eq 'Online') { Add-Line 'secure heartbeat retry' @{ sequence_number = 1; error = 'request timed out' } } }
      function Restart-Agent { $world.pid++; $world.start = [DateTime]::UtcNow; $world.running = $true; Add-Line 'agent starting' }
      function Add-Entry { param($Provider, $Id, $Properties) $world.entries += [ordered]@{ timeUtc = Format-LabUtc ([DateTime]::UtcNow); provider = $Provider; id = $Id; properties = $Properties } }
      # S drops and admits the ports when the window asks, and the agent then makes a request.
      function Read-LabAgentLog { param($SinceUtc, $Label)
        $asked = Get-Content -LiteralPath $NowPath -Tail 1
        if ($asked -match 'S drops') { $world.admitted = $false; $world.lines = @() }
        if ($asked -match 'S admits') { $world.admitted = $true }
        Send-Request
        return , @($world.lines) }
      function Wait-LabCondition { param($Describe, $Condition, $TimeoutSeconds, $IntervalSeconds) for ($i = 0; $i -lt 20; $i++) { if (& $Condition) { return 1 } }; throw "never: $Describe" }
      function Invoke-Act { param($State, $Act)
        $world.acts += $Act
        $State.dueUtc = Format-LabUtc ([DateTime]::UtcNow)
        $stops = { param($Control) Add-Line 'service stop requested' @{ control = $Control }; Add-Line 'final request' @{ sequence_number = 1 }; Send-Request 'GoingOffline'; Add-Line 'agent stopping' }
        switch ($Act) {
          { 'start-full', 'shutdown-s', 'restart' -contains $_ } { & $stops 'preshutdown'; Add-Entry 'Microsoft-Windows-Kernel-Boot' 27 @('0'); Restart-Agent; throw 'the computer went off' }
          'power-cut' { Add-Entry 'Microsoft-Windows-Kernel-Boot' 27 @('0'); Restart-Agent; throw 'the computer went off' }
          { 'start-fast', 'hibernate', 'sleep' -contains $_ } { Add-Line 'the computer is going to sleep'; Send-Request; Add-Line 'the computer is awake'; Add-Entry 'Microsoft-Windows-Kernel-Boot' 27 @('1') }
          'sc-stop' { & $stops 'stop'; $world.running = $false }
          'upgrade' { & $stops 'stop'; Restart-Agent }
          'kill' { Restart-Agent }
        } }
      Save-State ([pscustomobject]@{ leavings = @($Known.Keys); index = 0; phase = 'next'; adapters = @(); before = $null; actedUtc = $null; dueUtc = $null; returnUtc = $null })
      [System.IO.File]::WriteAllText($NowPath, '')
      $processes = 0
      do {
        $processes++
        $state = Read-State
        try { Invoke-Ladder -State $state } catch { if ($_.Exception.Message -ne 'the computer went off') { throw } }
      } while ($state.phase -ne 'done' -and $processes -lt 20)
      [ordered]@{ processes = $processes; phase = $state.phase; acts = $world.acts; fast = $world.fast } | ConvertTo-Json -Compress`,
    { CG_T_DIR: dir });
    const acts = ['upgrade', 'start-fast', 'start-full', 'shutdown-s', 'power-cut', 'restart', 'shutdown-s', 'start-fast', 'start-full', 'hibernate', 'sleep', 'restart', 'network', 'sc-stop', 'kill'];
    // Seven of them end the process; each is done once, and never again by the process that follows.
    assert.deepEqual(result, { processes: 8, phase: 'done', acts, fast: [1, 0, 1, 0] });

    const written = readFileSync(path.join(dir, 'leavings.jsonl'), 'utf8').trim().split(/\r?\n/).map((text) => JSON.parse(text));
    assert.deepEqual(written.map((r) => r.leaving.replace('offline-', '')), acts);
    assert.deepEqual(written.filter((r) => r.server === 'unreachable').map((r) => [r.leaving, r.finalRequest.answered, r.return.firstError]),
      ['offline-restart', 'offline-shutdown-s', 'offline-start-fast', 'offline-start-full'].map((name) => [name, false, 'request timed out']));
    for (const r of written.filter((one) => one.server === 'up')) assert.notEqual(r.return.firstAnswered, null, r.leaving);
    for (const r of written) assert.match(r.before.lastSequenceUtc, /^\d{4}-\d\d-\d\dT[\d:.]+Z$/, r.leaving);

    const window = readFileSync(path.join(dir, 'now.txt'), 'utf8').trim().split(/\r?\n/);
    assert.equal(window.length, 2 * acts.length + 2);
    assert.equal(window.filter((text) => text.includes('WAIT.')).length, 2);
    assert.match(window[2], /^\d\d:\d\d {2}\[2\/15 start-fast\] START > POWER > SHUT DOWN\. Leave it off 5 minutes\. Then press the power button, sign in and wait for the next line\.$/);
    // Whoever signs in again must not read the order just obeyed as the next one.
    assert.match(window[3], /^\d\d:\d\d {2}\[2\/15 start-fast\] It is back, and is being read: wait for the next line\.$/);
    assert.match(window.find((text) => text.includes(' hibernate]')), /wakes by itself at \d\d:\d\d\. Still off at \d\d:\d\d: press the power button\.$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The script's own end, each mode in a process of its own, with every command that touches Windows
// replaced by one that writes down how it was called.
test('it arms, runs, and puts back what it changed at the end, at a failure and when asked', { skip }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-e16-'));
  const recorded = ['Copy-Item', 'Enable-NetAdapter', 'Disable-NetAdapter', 'Set-ItemProperty', 'Remove-ItemProperty', 'Stop-Process', 'Write-VolumeCache', 'Unregister-ScheduledTask', 'Start-ScheduledTask', 'Stop-ScheduledTask', 'Start-LabService', 'Stop-LabService', 'Start-LabSetup', 'Initialize-LabInputs', 'Copy-LabInput', 'Save-LabMachine', 'Save-LabBuild', 'Save-LabEvents', 'Start-Sleep'];
  const main = (mode, ladder = '', env = {}) => run(['Read-State', 'Save-State', 'Show-Line', 'Remove-Task', 'Enable-Adapters', 'Restore-Machine'], `
    $calls = New-Object System.Collections.Generic.List[string]
    foreach ($name in '${recorded.join(',')}' -split ',') { Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create('$calls.Add("' + $name + ' $args")')) }
    function Register-ScheduledTask { param([switch]$Force, $TaskName, $Action, $Trigger, $Principal, $Settings) $calls.Add("Register-ScheduledTask $TaskName $Action $(@($Trigger | ForEach-Object { $_.Text }) -join ', ') $Principal") }
    function New-ScheduledTaskTrigger { param([switch]$Once, [switch]$AtStartup, [switch]$AtLogOn, $At, $User, $RepetitionInterval) [pscustomobject]@{ EndBoundary = ''; Text = "$(if ($AtStartup) { 'startup' } elseif ($AtLogOn) { 'logon' } else { "every $($RepetitionInterval.TotalMinutes) min" })" } }
    function New-ScheduledTaskAction { param($Execute, $Argument) $Argument }
    function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) "$LogonType" }
    function New-ScheduledTaskSettingsSet { "settings" }
    function Get-ScheduledTask { param($TaskName, $ErrorAction) $TaskName }
    function Get-NetAdapter { param([switch]$Physical) [pscustomobject]@{ InterfaceGuid = '{a}' }; [pscustomobject]@{ InterfaceGuid = '{b}' } }
    function Enable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$One, [switch]$Confirm) process { $calls.Add("enable $($One.InterfaceGuid)") } }
    function Get-ItemProperty { param($LiteralPath) [pscustomobject]@{ HiberbootEnabled = 1; ActivePowerScheme = 'plan-a' } }
    function Get-LabWriterRefusal { param($Path) }
    function Get-LabService { [pscustomobject]@{ State = 'Stopped' } }
    function Get-LabParam { param($Name) $Name }
    function Invoke-LabNative { param($Name, $FilePath, $Arguments) $calls.Add("$FilePath $Arguments"); [pscustomobject]@{ ExitCode = 0 } }
    function Write-Host { }
    function Wait-Server { param($TimeoutSeconds) $true }
    function Invoke-Ladder { param($State) ${ladder} }
    function Exit-Lab { param($Code, $Message) [ordered]@{ code = $Code; calls = @($calls) } | ConvertTo-Json -Compress | ForEach-Object { [Console]::Out.WriteLine($_) }; exit 0 }
    # A command the script calls and this test neither replaces nor knows as harmless stops it here.
    $harmless = 'Add-Type ConvertFrom-Json ConvertTo-Json ForEach-Object Get-CimInstance Get-Date Get-Process Join-Path New-TimeSpan Select-Object Sort-Object Split-Path Where-Object' -split ' '
    $loose = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -and $harmless -notcontains $_ -and -not (Test-Path "function:$_") } | Sort-Object -Unique)
    $defined = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Name })
    $loose = @($loose | Where-Object { $defined -notcontains $_ })
    if ($loose) { throw "not replaced: $loose" }
    foreach ($name in 'RunTask', 'WindowTask', 'NetworkTask') { Set-Variable -Name $name -Value ('CG-Lab-E16-' + $name.Replace('Task', '')) }
    $Ladder = Join-Path $env:CG_T_DIR 'ladder'; $StatePath = Join-Path $Ladder 'state.json'; $NowPath = Join-Path $Ladder 'now.txt'; $FastStartupKey = 'key'
    $script:Lab = [pscustomobject]@{ DryRun = $false; Evidence = $env:CG_T_DIR; ParameterFile = 'pe.json'; Pending = @{}; Unwritten = @{} }
    $Mode = '${mode}'; $Leavings = @($Known.Keys); $state = $null; $kit = $env:CG_T_DIR
    $try = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })
    if ($try.Count -ne 1) { throw 'the script has one try at its end' }
    . ([scriptblock]::Create($try[0].Extent.Text.Replace('$PSScriptRoot', '$kit')))`, { CG_T_DIR: dir, ...env });
  const state = () => JSON.parse(readFileSync(path.join(dir, 'ladder', 'state.json'), 'utf8'));
  const lastLine = () => readFileSync(path.join(dir, 'ladder', 'now.txt'), 'utf8').trim().split(/\r?\n/).at(-1);
  const back = (copy) => ['enable {a}', 'Unregister-ScheduledTask', 'Set-ItemProperty -LiteralPath key -Name HiberbootEnabled -Type DWord -Value 1', 'powercfg.exe /setactive plan-a', `powercfg.exe /delete ${copy}`, 'Start-LabService'];
  try {
    const armed = main('Arm');
    assert.equal(armed.code, 0);
    const copy = state().planCopy;
    assert.deepEqual([state().phase, state().index, state().fastStartup, state().plan], ['next', 0, 1, 'plan-a']);
    assert.deepEqual(armed.calls.filter((call) => call.startsWith('powercfg.exe')), [
      'powercfg.exe /a', `powercfg.exe /duplicatescheme plan-a ${copy}`,
      ...['rtcwake 1', 'standbyidle 0', 'hibernateidle 0', '7bc4a2f9-d8fc-4469-b07b-33eb785aaca0 0'].map((setting) => `powercfg.exe /setacvalueindex ${copy} sub_sleep ${setting}`),
      `powercfg.exe /setactive ${copy}`,
    ]);
    const tasks = armed.calls.filter((call) => call.startsWith('Register-ScheduledTask'));
    assert.equal(tasks.length, 2);
    // A start after a fast-startup shutdown fires no startup trigger: the ladder's has both.
    assert.match(tasks[0], /CG-Lab-E16-Run .*e16-goodbyes\.ps1" -Mode Run -ParameterFile "[^"]*e16-params\.json" .*startup.*every 1 min.*ServiceAccount/);
    assert.match(tasks[1], /CG-Lab-E16-Window .*Get-Content .*now\.txt.*Interactive/);
    assert.deepEqual(armed.calls.slice(-2), ['Start-ScheduledTask -TaskName CG-Lab-E16-Window', 'Start-ScheduledTask -TaskName CG-Lab-E16-Run']);
    assert.match(lastLine(), /The ladder starts: 15 leavings\./);
    // A second one is not armed over it.
    assert.equal(main('Arm').code, 1);

    const failed = main('Run', "$State.index = 2; $State.adapters = @('{a}'); throw 'Windows refused.'");
    assert.equal(failed.code, 1);
    for (const call of back(copy)) assert.ok(failed.calls.some((made) => made.startsWith(call)), call);
    assert.ok(!failed.calls.includes('enable {b}'), 'an adapter it did not cut is left alone');
    assert.equal(state().phase, 'stopped');
    assert.match(lastLine(), /STOPPED: Windows refused\. .*-Leavings start-full,shutdown-s,.*,kill$/);

    main('Arm');
    // Its last line counts the readings of this ladder: one was not as expected, and one is an earlier one's.
    mkdirSync(path.join(dir, 'made-Run'));
    const reading = (atUtc, name, match) => JSON.stringify({ atUtc, name, observed: 'False', match }) + '\r\n';
    writeFileSync(path.join(dir, 'made-Run', 'results.jsonl'), reading('2026-01-01T00:00:00.0000000Z', 'an earlier one', false)
      + reading('2999-01-01T00:00:00.0000000Z', 'sleep away for the 5 minutes S needs to read a return', false) + reading('2999-01-01T00:00:00.0000000Z', 'kill', true));
    const done = main('Run', "$State.adapters = @('{a}'); $State.phase = 'done'");
    assert.equal(done.code, 0);
    for (const call of back(state().planCopy)) assert.ok(done.calls.some((made) => made.startsWith(call)), call);
    assert.deepEqual(done.calls.filter((call) => call.startsWith('Unregister')).map((call) => call.match(/CG-Lab-E16-\w+/)[0]), ['CG-Lab-E16-Network', 'CG-Lab-E16-Wake', 'CG-Lab-E16-Run']);
    assert.equal(state().phase, 'done');
    assert.match(lastLine(), /DONE\. \d+ readings, 1 not as expected\. Say it in the chat/);
    assert.match(readFileSync(path.join(dir, 'ladder', 'now.txt'), 'utf8'), /NOT AS EXPECTED: sleep away for the 5 minutes S needs to read a return: 'False'\r?\n/);

    main('Arm');
    const asked = main('Restore');
    assert.equal(asked.code, 0);
    assert.equal(asked.calls[0], 'Stop-ScheduledTask -TaskName CG-Lab-E16-Run');
    assert.ok(asked.calls.some((call) => /^Unregister-ScheduledTask .*CG-Lab-E16-Window/.test(call)));
    assert.equal(state().phase, 'stopped');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The cut of the network has an end that does not depend on the ladder.
test('the task that enables the adapters again is registered before they are disabled', () => {
  const text = readFileSync(script, 'utf8');
  const act = text.slice(text.indexOf('function Invoke-Act'), text.indexOf('# Whether what left is back.'));
  const task = act.indexOf('Register-LabSystemTask -Name $NetworkTask');
  assert.ok(task > 0 && task < act.indexOf('Disable-NetAdapter'));
});
