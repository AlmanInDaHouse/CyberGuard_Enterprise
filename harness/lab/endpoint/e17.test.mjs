// E17's script (e17-sessions.ps1), on the development host: its readings, given made-up counts and
// lines; its generators, at a small rate, for real; and the order of its parts, over a made-up
// computer. The script never runs past its guard, and what takes a computer away (Suspend-Pc,
// Restart-Pc, the tasks, the power plan) is replaced or never loaded. Windows alone; CI does not run it.
//
//   node --test harness/lab/endpoint/e17.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repository = path.join(here, '..', '..', '..');
const script = path.join(here, 'e17-sessions.ps1');
const measure = path.join(repository, 'services', 'ingest', 'bench', 'measure');
const text = readFileSync(script, 'utf8');
const skip = process.platform !== 'win32';

// Runs PowerShell with common.ps1, the script's literal tables and all its functions but those that
// take the computer away, and nothing else of it; returns the JSON it prints last.
function run(body, env = {}) {
  const command = `
    $ErrorActionPreference = 'Stop'
    . $env:CG_T_COMMON
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_SCRIPT, [ref]$null, [ref]$null)
    foreach ($set in $ast.EndBlock.Statements) {
      if ($set -isnot [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
      if ($set.Left.Extent.Text -ceq '$Known') { . ([scriptblock]::Create($set.Extent.Text)); continue }
      try { $value = $set.Right.Expression.SafeGetValue() } catch { continue }
      Set-Variable -Name $set.Left.VariablePath.UserPath -Value $value
    }
    foreach ($function in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
      if ('Suspend-Pc', 'Restart-Pc' -notcontains $function.Name) { . ([scriptblock]::Create($function.Extent.Text)) }
    }
    $script:Lab = [pscustomobject]@{ DryRun = $false; Evidence = $env:CG_T_DIR; Seq = 0; Params = [pscustomobject]@{ evidenceRoot = $env:CG_T_DIR }; ParameterFile = 'pe.json'; Pending = @{}; Unwritten = @{} }
    function Write-Host { }
    ${body}`;
  const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command], {
    encoding: 'utf8', env: { ...process.env, CG_T_COMMON: path.join(here, 'common.ps1'), CG_T_SCRIPT: script, ...env }, timeout: 55000,
  });
  assert.equal(child.status, 0, child.stdout + child.stderr);
  return JSON.parse(child.stdout.trim().split(/\r?\n/).at(-1));
}

function withFolder(body) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-lab-e17-'));
  try { return body(dir); } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); }
}

test('each mode refuses on the development host before it does anything', { skip: skip || existsSync('C:/cg-lab/lab-host.json') }, () => {
  for (const mode of ['Arm', 'Run', 'Restore']) {
    const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script, '-ParameterFile', path.join(here, 'lab-params.example.pe.json'), '-Mode', mode], { encoding: 'utf8', timeout: 55000 });
    assert.equal(child.status, 2, child.stdout + child.stderr);
    assert.match(child.stderr, /^e17 (arm|run|restore): refused: the lab mark .* is absent/);
  }
});

test('what it names is there: the agent\'s lines, the ladder\'s rung, the instrument\'s files', { skip }, () => {
  const read = run('[ordered]@{ lines = $LossLines; rung = $Rung; brought = $Brought; poll = $PollSeconds; minutes = @($Known.Values | ForEach-Object { $_.minutes }) } | ConvertTo-Json -Compress');
  const source = path.join(repository, 'agent', 'cg-agent', 'src');
  const agent = readdirSync(source, { recursive: true }).filter((file) => file.endsWith('.rs')).map((file) => readFileSync(path.join(source, file), 'utf8')).join('\n');
  for (const line of read.lines) assert.ok(agent.includes(`"${line}"`), line);
  for (const field of ['launches_without_record_since_last_pass', 'response_status']) assert.ok(agent.includes(field) && text.includes(field), field);
  // The agent's poll, whose lines the script waits for, comes before the wait ends.
  const poll = Number(/HYGIENE_INTERVAL: Duration = Duration::from_secs\((\d+)\)/.exec(agent)[1]);
  assert.ok(read.poll > poll + 10, `${read.poll} s for a poll each ${poll} s`);
  const ladder = JSON.parse(readFileSync(path.join(measure, 'ladder.json'), 'utf8'));
  assert.ok(ladder.steps.some((step) => step.name === read.rung), read.rung);
  assert.ok(ladder.tailMs > poll * 1000, 'the ladder\'s own end holds the agent\'s last poll');
  for (const file of read.brought.filter((name) => name !== 'node.exe')) assert.ok(existsSync(path.join(measure, '..', file)), file);
  // Its minutes are the ladder's own, and those of the waits it adds.
  const seconds = (ladder.settleMs + ladder.tailMs + ladder.steps.length * (ladder.stepMs + ladder.quietMs)) / 1000;
  assert.ok(read.minutes[0] * 60 > seconds && read.minutes[0] * 60 < seconds + 120, `${seconds} s`);
  assert.equal(read.minutes.reduce((a, b) => a + b, 0), 35);
});

// Two sessions' counts, and the agent's lines of a loss, as the agent writes them.
const at = (seconds) => new Date(Date.UTC(2027, 0, 5, 10, 0, 0) + seconds * 1000).toISOString();
const line = (seconds, message, fields = {}) => JSON.stringify({ timestamp: at(seconds), level: 'WARN', fields: { message, ...fields } });
const beat = (seconds, status = 200) => line(seconds, 'signed heartbeat sent', { response_status: status });

test('a window says what each session lost, and a count that was not read is no zero', { skip }, () => withFolder((dir) => {
  const count = (code, events, logman) => ({ code, eventsLost: events, buffersLost: events === null ? null : 0, buffersWritten: 9, logmanBuffersLost: logman });
  const reading = (first, second) => ({ processId: 40, 'CGAgent-KernelProcess': first, 'CGAgent-KernelTrace': second });
  const cases = {
    lost: { before: reading(count(0, 2, 0), count(0, 5, 0)), after: reading(count(0, 9, 1), count(0, 5, 0)), lines: [beat(10), line(60, 'ETW reported lost events', { events_lost: 9, delta_since_last_poll: 7, session_name: 'CGAgent-KernelProcess' }), line(61, 'process starts not joined to their kernel record', { launches_without_record_since_last_pass: 3 }), line(121, 'process starts not joined to their kernel record', { launches_without_record_since_last_pass: 4 })] },
    // A session opened in between: its count begins at 0.
    opened: { before: null, after: reading(count(0, 1, 0), count(0, 0, 0)), lines: [beat(10)] },
    // The session is gone, and the agent's log is empty: no data, in each.
    gone: { before: reading(count(0, 2, 0), count(0, 5, 0)), after: reading(count(0, 2, 0), count(4201, null, null)), lines: [] },
    // It was not there before: what it lost since then is not known, however high its count is now.
    unread: { before: reading(count(4201, null, null), count(0, 5, 0)), after: reading(count(0, 6, 0), count(0, 5, 0)), lines: [beat(10)] },
    // The count went back: another session than the one before.
    back: { before: reading(count(0, 2, 0), count(0, 5, 0)), after: reading(count(0, 0, 0), count(0, 5, 0)), lines: [beat(10, 503)] },
    // Nothing was made, or nobody said: nothing lost says nothing.
    idle: { before: reading(count(0, 2, 0), count(0, 5, 0)), after: reading(count(0, 2, 0), count(0, 5, 0)), lines: [beat(10)], made: { processes: 0, connections: 0, failed: 4500, generatorsWithoutCount: 1 } },
    unsaid: { before: reading(count(0, 2, 0), count(0, 5, 0)), after: reading(count(0, 2, 0), count(0, 5, 0)), lines: [beat(10)], made: null },
  };
  for (const one of Object.values(cases)) if (one.made === undefined) one.made = { processes: 7, connections: 70, failed: 0, generatorsWithoutCount: 0 };
  const results = run(`
    $WindowsPath = Join-Path $env:CG_T_DIR 'windows.jsonl'
    $results = [ordered]@{}
    function Add-LabResult { param($Name, $Observed, [object[]]$Expected, $Note)
      $verdict = $null
      if ($PSBoundParameters.ContainsKey('Expected')) { $verdict = (@($Expected | ForEach-Object { "$_" }) -contains "$Observed") }
      $results[$Name] = @("$Observed", $verdict) }
    foreach ($case in (ConvertFrom-Json $env:CG_T_CASES).PSObject.Properties) {
      $lines = @($case.Value.lines | ForEach-Object { ConvertFrom-LabAgentLine -Line $_ -File 'agent.jsonl' })
      Save-Window -Name $case.Name -From (ConvertFrom-LabUtc '${at(0)}') -To (ConvertFrom-LabUtc '${at(125.5)}') -Before $case.Value.before -After $case.Value.after -Lines $lines -Made $case.Value.made
    }
    [ordered]@{ results = $results
      logman = @((Get-LogmanLost @('Tama?o del b?fer:     32', 'B?feres perdidos:     12', 'B?feres escritos:     576')), (Get-LogmanLost @('Buffer Size:          32', 'Buffers Lost:         3')), "$(Get-LogmanLost @('Error:'))", "$(Get-LogmanLost $null)")
    } | ConvertTo-Json -Compress -Depth 5`, { CG_T_DIR: dir, CG_T_CASES: JSON.stringify(cases) });
  const said = results.results;
  assert.deepEqual(results.logman, [12, 3, '', '']);
  assert.deepEqual(said['lost: events CGAgent-KernelProcess lost'], ['7', null]);
  assert.deepEqual(said['lost: events CGAgent-KernelTrace lost'], ['0', null]);
  assert.deepEqual(said['lost: starts the agent sent without their record, by its own lines'], ['7', null]);
  assert.deepEqual(said['lost: the agent was answered'], ['True', true]);
  assert.deepEqual(said['opened: events CGAgent-KernelProcess lost'], ['1', null]);
  assert.deepEqual(said['gone: CGAgent-KernelTrace was read before and after'], ['False', false]);
  assert.deepEqual(said['gone: events CGAgent-KernelTrace lost'], ['no data', null]);
  assert.deepEqual(said['gone: the agent was answered'], ['False', false]);
  assert.deepEqual(said['gone: starts the agent sent without their record, by its own lines'], ['no data', null]);
  assert.deepEqual(said['unread: events CGAgent-KernelProcess lost'], ['no data', null]);
  assert.deepEqual(said['unread: CGAgent-KernelProcess was read before and after'], ['False', false]);
  assert.deepEqual(said['back: CGAgent-KernelProcess was read before and after'], ['False', false]);
  assert.deepEqual(said['back: the agent was answered'], ['False', false]);
  const load = (name) => ['the load made processes', 'the load made connections', 'generators that did not say what they made'].map((what) => said[`${name}: ${what}`]);
  assert.deepEqual(load('lost'), [['True', true], ['True', true], ['0', true]]);
  assert.deepEqual(load('idle'), [['False', false], ['False', false], ['1', false]]);
  assert.deepEqual(load('unsaid'), [['False', false], ['False', false], ['', false]]);

  const windows = readFileSync(path.join(dir, 'windows.jsonl'), 'utf8').trim().split(/\r?\n/).map((raw) => JSON.parse(raw));
  assert.deepEqual(windows.map((window) => window.window), Object.keys(cases));
  // The limits are what lab-server-response.sh capture takes: 13 digits, PE's own clock.
  assert.deepEqual([windows[0].fromMs, windows[0].toMs], [Date.parse(at(0)), Date.parse(at(125.5))]);
  assert.match(`${windows[0].fromMs}`, /^[0-9]{13}$/);
  assert.deepEqual(windows[0].sessions['CGAgent-KernelProcess'], { eventsLost: 7, buffersLost: 0, logmanBuffersLost: 1 });
  assert.deepEqual(windows[2].sessions['CGAgent-KernelTrace'], { eventsLost: null, buffersLost: null, logmanBuffersLost: null });
  assert.equal(windows[0].agentLinesOfALoss.length, 3);
}));

test('the generators run at the rung\'s rates, split as the ladder splits them, and say what they made', { skip }, () => withFolder((dir) => {
  // A node.exe of its own, as on PE: whatever is left of a load is ended by that program's path.
  const files = path.join(dir, 'files');
  mkdirSync(files);
  copyFileSync(process.execPath, path.join(files, 'node.exe'));
  cpSync(path.join(measure, 'generators'), path.join(files, 'measure', 'generators'), { recursive: true });
  writeFileSync(path.join(files, 'measure', 'ladder.json'), JSON.stringify({ perWorker: { proc: 3, tcp: 20 }, steps: [{ name: 'proc_25', proc: 25, tcp: 0 }, { name: 'both_50_500', proc: 5, tcp: 30 }] }));
  const read = run(`
    $Node = Join-Path $env:CG_T_FILES 'node.exe'; $Measure = Join-Path $env:CG_T_FILES 'measure'
    $load = Start-Load 'here' 2
    $atWork = Test-LoadRuns $load
    $made = Complete-Load $load 30
    # One generator that ended by itself: the load is not at work, whatever the others do.
    $less = Start-Load 'less' 60
    $less.Workers[0].Process.Kill(); $less.Workers[0].Process.WaitForExit()
    $lessWorks = Test-LoadRuns $less
    Stop-Load
    # One that would go on for a minute, ended by Stop-Load: it says nothing of what it made.
    # It starts while another load still holds the generators' input, as one does after a load that was cut.
    $held = [System.IO.File]::Open((Join-Path $env:CG_T_DIR 'empty.txt'), 'Open', 'ReadWrite', 'ReadWrite')
    $long = Start-Load 'long' 60
    $held.Close()
    Stop-Load
    [void]$long.Server.Process.WaitForExit(10000)
    $cut = Complete-Load $long 10
    [ordered]@{ made = $made; atWork = $atWork; lessWorks = $lessWorks; priority = Get-RunPriority; mine = "$((Get-Process -Id $PID).PriorityClass)"; workers = $load.Workers.Count; cut = $cut; left = @(Get-Process -Name node -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Node }).Count } | ConvertTo-Json -Compress`, { CG_T_DIR: dir, CG_T_FILES: files });
  assert.equal(read.workers, 4);
  assert.ok(read.made.processes >= 4 && read.made.processes <= 10, JSON.stringify(read.made));
  assert.ok(read.made.connections >= 30 && read.made.connections <= 60, JSON.stringify(read.made));
  assert.deepEqual([read.made.failed, read.made.generatorsWithoutCount], [0, 0]);
  assert.deepEqual([read.atWork, read.lessWorks], [true, false]);
  // The four, and the server they needed.
  assert.deepEqual([read.cut.generatorsWithoutCount, read.left], [5, 0]);
  assert.equal(read.priority, read.mine);
}));

// The script's own end over a made-up computer. A restart ends the process that asked for it, and
// the next one goes on from the state on the disk.
const recorded = ['Copy-Item', 'Unregister-ScheduledTask', 'Start-ScheduledTask', 'Stop-ScheduledTask', 'Save-LabMachine', 'Save-LabBuild', 'Start-Sleep', 'Stop-Load'];
const main = (dir, mode, { parts = '', after = false, world = '' } = {}) => run(`
    $calls = New-Object System.Collections.Generic.List[string]
    foreach ($name in '${recorded.join(',')}' -split ',') { Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create('$calls.Add(("' + $name + ' $args").Trim())')) }
    $clock = @{ boot = [DateTime]::UtcNow.AddHours(-1); lost = 0; code = 0; tasks = @('CG-Lab-E17-Run', 'CG-Lab-E17-Window', 'CG-Lab-E17-Wake') }
    function Register-ScheduledTask { param([switch]$Force, $TaskName, $Action, $Trigger, $Principal, $Settings) $calls.Add("Register-ScheduledTask $TaskName $Action $(@($Trigger | ForEach-Object { $_.Text }) -join ', ') $Principal $Settings") }
    function New-ScheduledTaskTrigger { param([switch]$Once, [switch]$AtStartup, [switch]$AtLogOn, $At, $User, $RepetitionInterval) [pscustomobject]@{ EndBoundary = ''; Text = "$(if ($AtStartup) { 'startup' } elseif ($AtLogOn) { 'logon' } else { "every $($RepetitionInterval.TotalMinutes) min" })" } }
    function New-ScheduledTaskAction { param($Execute, $Argument) $Argument }
    function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) "$LogonType" }
    function New-ScheduledTaskSettingsSet { param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable, $MultipleInstances, $ExecutionTimeLimit, $Priority, [switch]$WakeToRun, $DeleteExpiredTaskAfter) "priority $Priority" }
    function Get-ScheduledTask { param($TaskName, $ErrorAction) if ($clock.tasks -contains $TaskName) { $TaskName } }
    function Get-LabPlan { 'plan-a' }
    function Get-LabWriterRefusal { param($Path) }
    function Get-LabService { [pscustomobject]@{ State = 'Running'; ProcessId = 40 } }
    function Start-LabSign { param($Folder, $Name) $calls.Add("sign $Name in phase $((Read-State).phase)") }
    function Invoke-LabNative { param($Name, $FilePath, $Arguments, $TimeoutSeconds)
      if ($Name -notlike 'logman-*') { $calls.Add("$(Split-Path -Leaf $FilePath) $Arguments") }
      if ($Name -eq 'ladder') { $out = $Arguments -replace '^.*--out ', ''; [void](New-Item -ItemType Directory -Force $out); [System.IO.File]::WriteAllText("$out/steps.jsonl", '{"name":"proc_25","procRate":25,"tcpRate":0,"startMs":1798282800000,"endMs":1798282860000,"made":{"processes":1500,"procFailed":0,"connections":0,"tcpFailed":0}}' + [Environment]::NewLine + '{"name":"tcp_250","procRate":0,"tcpRate":250,"startMs":1798282875000,"endMs":1798282935000,"made":{"processes":0,"procFailed":0,"connections":15000,"tcpFailed":2}}') }
      [pscustomobject]@{ ExitCode = 0; Stdout = @('Buffers Lost:         0'); Stderr = @() } }
    function Get-TraceCounts { param($Name) $clock.lost++; return , @($clock.code, $clock.lost, 0, 0, 1) }
    function Read-LabAgentLog { param($SinceUtc, $Label) return , @([pscustomobject]@{ Time = [DateTime]::UtcNow.AddSeconds(-1); Message = 'signed heartbeat sent'; Fields = @{ response_status = 200 }; Raw = '{}' }) }
    function Get-LabEvents { param($LogName, $ProviderName, $Id, $SinceUtc) @{ events = @(@{ id = $Id }) } }
    function Wait-LabCondition { param($Describe, $Condition, $TimeoutSeconds, $IntervalSeconds) for ($i = 0; $i -lt 5; $i++) { if (& $Condition) { return 1 } }; return $null }
    function Get-BootTime { $clock.boot }
    function Start-Load { param($Label, $Seconds) $calls.Add("load $Label $Seconds"); $Label }
    function Test-LoadRuns { param($Load) $true }
    function Get-RunPriority { 'Normal' }
    function Complete-Load { param($Load) $calls.Add("complete $Load"); [ordered]@{ processes = 10; connections = 100; failed = 0; generatorsWithoutCount = 0 } }
    function Suspend-Pc { param($Due) $calls.Add("suspend, back in $([math]::Round(($Due - [DateTime]::UtcNow).TotalMinutes)) min, plan $((Read-State).plan)") }
    function Restart-Pc { $calls.Add("restart in phase $((Read-State).phase)"); throw 'the computer went off' }
    function Exit-Lab { param($Code, $Message) [ordered]@{ code = $Code; calls = @($calls) } | ConvertTo-Json -Compress | ForEach-Object { [Console]::Out.WriteLine($_) }; exit 0 }
    ${world}
    $harmless = 'Add-Type ConvertFrom-Json ConvertTo-Json ForEach-Object Get-CimInstance Get-Date Get-Process Join-Path New-TimeSpan Split-Path Start-Process Stop-Process Test-Path Where-Object' -split ' '
    $loose = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -and $harmless -notcontains $_ -and -not (Test-Path "function:$_") } | Sort-Object -Unique)
    if ($loose) { throw "not replaced: $loose" }
    $script:Lab.Evidence = Join-Path $env:CG_T_DIR "e17/$([DateTime]::UtcNow.Ticks)-${mode}"; [void][System.IO.Directory]::CreateDirectory($script:Lab.Evidence)
    $Live = Join-Path $env:CG_T_DIR 'e17/live'; $StatePath = Join-Path $Live 'state.json'; $NowPath = Join-Path $Live 'now.txt'; $WindowsPath = Join-Path $Live 'windows.jsonl'; $FilesDir = 'C:/cg-lab/e17'; $Node = 'node.exe'; $Measure = 'measure'
    $Mode = '${mode}'; $AfterE16 = $${after}; $Parts = @('${parts}' -split ',' | Where-Object { $_ }); if (-not $Parts) { $Parts = @($Known.Keys) }
    $state = $null; $kit = $env:CG_T_DIR
    $try = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })
    if ($try.Count -ne 1) { throw 'the script has one try at its end' }
    # The restart ends the process there: its own catch, which a computer that goes off never runs, does not.
    . ([scriptblock]::Create($try[0].Extent.Text.Replace('$PSScriptRoot', '$kit').Replace('$failure = $_.Exception.Message' + [Environment]::NewLine + '    Write-LabLog', 'if ($_.Exception.Message -eq ''the computer went off'') { Exit-Lab -Code 99 }; $failure = $_.Exception.Message' + [Environment]::NewLine + '    Write-LabLog')))`, { CG_T_DIR: dir });
const files = (dir) => ({
  state: () => JSON.parse(readFileSync(path.join(dir, 'e17', 'live', 'state.json'), 'utf8')),
  window: () => readFileSync(path.join(dir, 'e17', 'live', 'now.txt'), 'utf8').trim().split(/\r?\n/),
  windows: () => readFileSync(path.join(dir, 'e17', 'live', 'windows.jsonl'), 'utf8').trim().split(/\r?\n/).map((raw) => JSON.parse(raw)),
});

test('the parts go through a sleep and a restart, and the computer is put back', { skip }, () => withFolder((dir) => {
  const { state, window, windows } = files(dir);
  const armed = main(dir, 'Arm');
  assert.equal(armed.code, 0);
  assert.deepEqual([state().phase, state().index, state().parts, state().plan], ['waiting', 0, ['ladder', 'sleep', 'restart'], null]);
  const tasks = armed.calls.filter((call) => call.startsWith('Register-ScheduledTask'));
  assert.match(tasks[0], /CG-Lab-E17-Run .*e17-sessions\.ps1" -Mode Run -FilesDir "C:.cg-lab.e17" -ParameterFile "[^"]*e17-params\.json" startup, every 1 min ServiceAccount priority 4$/, 'at the agent\'s own priority: 7, the default, would have the agent served before the load');
  assert.match(tasks[1], /CG-Lab-E17-Window .*Get-Content .*now\.txt.* logon Interactive priority $/);
  // Arming changes no setting: the plan is the run's to change, once it begins.
  assert.ok(!armed.calls.some((call) => call.startsWith('powercfg.exe') && call !== 'powercfg.exe /a'), armed.calls.join('\n'));
  assert.equal(main(dir, 'Arm').code, 1, 'a second one is not armed over it');

  const first = main(dir, 'Run');
  assert.equal(first.code, 99, first.calls.join('\n'));
  const order = first.calls.filter((call) => /^(load|complete|suspend|restart|node\.exe|powercfg\.exe \/setactive)/.test(call));
  const copy = state().planCopy;
  assert.equal(order.length, 9, order.join('\n'));
  assert.equal(order[0], `powercfg.exe /setactive ${copy}`);
  assert.match(order[1], /^node\.exe measure.lab-endpoint\.mjs 61 --out .*ladder$/);
  // The load covers the sleep and two minutes after it; one is counted before the restart, and one is
  // at work when the computer goes.
  assert.deepEqual(order.slice(2), ['load sleep 390', 'suspend, back in 3 min, plan plan-a', 'complete sleep', 'load restart-before 90', 'complete restart-before', 'load restart-at-work 900', 'restart in phase left']);
  assert.deepEqual([state().phase, state().index], ['left', 2]);

  // The startup task, after the restart.
  const second = main(dir, 'Run', { world: '$clock.boot = [DateTime]::UtcNow.AddSeconds(5)' });
  assert.equal(second.code, 0, second.calls.join('\n'));
  assert.deepEqual(second.calls.filter((call) => call.startsWith('load')), ['load restart-after 120']);
  assert.deepEqual(second.calls.filter((call) => /^(powercfg|Unregister|sign|Stop-Load)/.test(call)), [
    'Stop-Load', 'Unregister-ScheduledTask -TaskName CG-Lab-E17-Wake -Confirm: False', 'powercfg.exe /setactive plan-a', `powercfg.exe /delete ${copy}`,
    'Unregister-ScheduledTask -TaskName CG-Lab-E17-Run -Confirm: False', 'sign cg-e17-done.exe in phase done',
  ]);
  assert.deepEqual(windows().map((one) => one.window), ['ladder proc_25', 'ladder tcp_250', 'ladder', 'sleep', 'restart, before it', 'restart, after it']);
  assert.deepEqual([windows()[0].fromMs, windows()[0].toMs], [1798282800000, 1798282862000]);
  // The counts of a session opened by the restart begin at 0; before it, they are a difference.
  assert.ok(windows()[5].sessions['CGAgent-KernelTrace'].eventsLost > 0);
  // What was made of each, across the restart too.
  assert.deepEqual(windows()[2].made, { processes: 1500, connections: 15000, failed: 2, generatorsWithoutCount: 0 });
  for (const one of windows().slice(3)) assert.deepEqual(one.made, { processes: 10, connections: 100, failed: 0, generatorsWithoutCount: 0 }, one.window);
  assert.deepEqual(state().plan, null);
  assert.match(window()[0], /^\d\d:\d\d {2}It begins: leave the computer alone until about \d\d:\d\d\. It sleeps and restarts by itself\.$/);
  assert.match(window()[1], /\[1\/3 ladder\] Hands off for some 19 minutes: the load goes up step by step\.$/);
  assert.match(window().find((said) => said.includes('2/3 sleep')), /wakes by itself at \d\d:\d\d\. Still asleep at \d\d:\d\d: press the power button\.$/);
  assert.match(window().at(-1), /DONE\. [1-9]\d readings, 0 not as expected\. Say it in the chat, and take .*e17 with you\.$/);
  assert.ok(!window().some((said) => said.includes('NOT AS EXPECTED')), window().join('\n'));
}));

test('its last line counts what was not as expected, before the restart too, and says which parts to repeat', { skip }, () => withFolder((dir) => {
  const { state, window } = files(dir);
  main(dir, 'Arm');
  // The ladder's connections failed, and the generators had died when the computer restarted.
  const first = main(dir, 'Run', { world: `
    function Test-LoadRuns { param($Load) $false }
    $native = ${'$'}{function:Invoke-LabNative}
    function Invoke-LabNative { param($Name, $FilePath, $Arguments, $TimeoutSeconds)
      & $native -Name $Name -FilePath $FilePath -Arguments $Arguments
      if ($Name -eq 'ladder') { $steps = "$($Arguments -replace '^.*--out ', '')/steps.jsonl"; [System.IO.File]::WriteAllText($steps, [System.IO.File]::ReadAllText($steps).Replace('15000', '0')) } }` });
  assert.equal(first.code, 99, first.calls.join('\n'));
  const second = main(dir, 'Run', { world: '$clock.boot = [DateTime]::UtcNow.AddSeconds(5)' });
  assert.equal(second.code, 0, second.calls.join('\n'));
  const off = window().filter((said) => said.includes('NOT AS EXPECTED: ')).map((said) => said.replace(/^.*NOT AS EXPECTED: /, ''));
  assert.deepEqual(off, [
    "ladder: rungs that made none of what they asked for: 'tcp_250'", "ladder: the load made connections: 'False'",
    "restart, before it: every generator was at work when it restarted: 'False'",
  ]);
  // The sleep went well: it is not run again.
  assert.match(window().at(-1), /DONE\. \d+ readings, 3 not as expected\. Say it in the chat, .* Before E15 and before the agent is removed, -Parts ladder,restart runs again what is left or failed\.$/);

  // What an earlier run read is not this one's; a line of this one's that a shutdown broke is told.
  main(dir, 'Arm', { parts: 'sleep' });
  mkdirSync(path.join(dir, 'e17', 'broken-Run'));
  writeFileSync(path.join(dir, 'e17', 'broken-Run', 'results.jsonl'), '{"atUtc":');
  const again = main(dir, 'Run', { world: "function Get-RunPriority { 'BelowNormal' }" });
  assert.equal(again.code, 0, again.calls.join('\n'));
  assert.equal(state().phase, 'done');
  const told = window().filter((said) => said.includes('NOT AS EXPECTED: ')).join('\n');
  assert.match(told, /NOT AS EXPECTED: the load's priority: 'BelowNormal'/);
  assert.match(told, /NOT AS EXPECTED: a line of .*broken-Run.results\.jsonl: 'not readable'/);
  assert.match(window().at(-1), /DONE\. \d+ readings, 2 not as expected\. Say it in the chat, and take .*e17 with you\.$/);
}));

test('armed before E16, it begins only once E16 has ended and put the computer back', { skip }, () => withFolder((dir) => {
  const { state, window } = files(dir);
  const e16 = path.join(dir, 'e16', 'ladder', 'state.json');
  mkdirSync(path.dirname(e16), { recursive: true });
  // An earlier E16's end is not this one's.
  writeFileSync(e16, '{"phase":"done"}');
  spawnSync('powershell.exe', ['-NoProfile', '-Command', `(Get-Item -LiteralPath '${e16}').LastWriteTimeUtc = [DateTime]::UtcNow.AddHours(-3)`]);
  assert.equal(main(dir, 'Arm', { after: true, parts: 'ladder' }).code, 0);
  assert.match(window()[0], /This one waits for E16 to end, and then begins by itself\. Now start e16-goodbyes\.ps1/);
  const ended = (world) => run(`
    ${world}
    Get-E16End ([pscustomobject]@{ armedUtc = '${state().armedUtc}' }) | ConvertTo-Json`, { CG_T_DIR: dir });
  const gone = 'function Get-ScheduledTask { param($TaskName, $ErrorAction) }';
  assert.equal(ended(gone), '');
  writeFileSync(e16, '{"phase":"left"}');
  assert.equal(ended(gone), '');
  writeFileSync(e16, '{"phase":"done"}');
  // Done, and its startup task still puts the computer back.
  assert.equal(ended("function Get-ScheduledTask { param($TaskName, $ErrorAction) if ($TaskName -eq 'CG-Lab-E16-Run') { $TaskName } }"), '');
  assert.equal(ended(gone), 'done');

  // It never ends: the run stops, and nothing of the computer was changed.
  const unchanged = (run) => assert.ok(!run.calls.some((call) => /^(powercfg|load|suspend|restart|node)/.test(call)), run.calls.join('\n'));
  writeFileSync(e16, '{"phase":"left"}');
  const never = main(dir, 'Run');
  assert.equal(never.code, 1);
  unchanged(never);
  assert.equal(state().phase, 'stopped');
  assert.match(window().at(-1), /STOPPED: E16's ladder did not end in 12 hours\./);

  // It stopped, or was given up: this one does not begin later, under whoever repeats its leavings.
  assert.equal(main(dir, 'Arm', { after: true, parts: 'sleep' }).code, 0);
  writeFileSync(e16, '{"phase":"stopped"}');
  assert.equal(ended(gone), 'stopped');
  const gaveUp = main(dir, 'Run');
  assert.equal(gaveUp.code, 1);
  unchanged(gaveUp);
  assert.equal(state().phase, 'stopped');
  assert.ok(gaveUp.calls.includes('sign cg-e17-done.exe in phase stopped'), gaveUp.calls.join('\n'));
  assert.match(window().at(-1), /STOPPED: E16 stopped, so this one did not begin\. .* -AfterE16 before E16\. .* -Parts sleep runs again/);

  // It ended: this one begins.
  assert.equal(main(dir, 'Arm', { after: true, parts: 'sleep' }).code, 0);
  writeFileSync(e16, '{"phase":"done"}');
  const begun = main(dir, 'Run');
  assert.equal(begun.code, 0, begun.calls.join('\n'));
  assert.ok(begun.calls.includes('load sleep 390'), begun.calls.join('\n'));
}));

test('a failure, a computer that goes off in the middle of a part, and Restore put the computer back', { skip }, () => withFolder((dir) => {
  const { state, window } = files(dir);
  main(dir, 'Arm');
  // The sessions are not there: nothing is read of them.
  const none = main(dir, 'Run', { world: '$clock.code = 4201' });
  assert.equal(none.code, 1);
  assert.ok(none.calls.includes('powercfg.exe /setactive plan-a') && none.calls.includes('Stop-Load'), none.calls.join('\n'));
  assert.equal(state().phase, 'stopped');
  assert.match(window().at(-1), /STOPPED: the agent does not run with both sessions, or is not answered\. \d+ readings, 0 not as expected\. .* -Parts ladder,sleep,restart runs again what is left or failed\.$/);

  main(dir, 'Arm', { parts: 'sleep,restart' });
  const file = path.join(dir, 'e17', 'live', 'state.json');
  writeFileSync(file, JSON.stringify({ ...state(), phase: 'busy', plan: 'plan-a', planCopy: 'plan-b' }));
  const off = main(dir, 'Run');
  assert.equal(off.code, 1);
  assert.ok(!off.calls.some((call) => call.startsWith('load')), 'the part is not begun again by itself');
  assert.ok(off.calls.includes('powercfg.exe /delete plan-b'));
  assert.match(window().at(-1), /STOPPED: the computer went off in the middle of sleep\. .* -Parts sleep,restart runs again what is left or failed\.$/);

  main(dir, 'Arm');
  const asked = main(dir, 'Restore');
  assert.equal(asked.code, 0);
  assert.equal(asked.calls[0], 'Stop-ScheduledTask -TaskName CG-Lab-E17-Run');
  assert.ok(asked.calls.some((call) => /^Unregister-ScheduledTask .*CG-Lab-E17-Window/.test(call)));
  assert.equal(state().phase, 'stopped');
}));
