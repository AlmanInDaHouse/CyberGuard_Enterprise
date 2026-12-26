// E15's script (e15-isolation.ps1), on the development host: it parses, its guard refuses here, and
// its functions that need no lab, given fixtures. Its probe and the peer (../peer/e15-peer.mjs) run
// together over loopback alone. No step of it runs. Windows alone; CI does not run it.
//
//   node --test harness/lab/endpoint/e15.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const script = path.join(here, 'e15-isolation.ps1');
const response = path.join(here, '..', '..', '..', 'agent', 'cg-agent', 'src');
const skip = process.platform !== 'win32';
const arguments_ = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass'];

// common.ps1, then the script's functions and its literal variables, read with PowerShell's parser:
// nothing else of the script runs.
const load = `
  $ErrorActionPreference = 'Stop'; . $env:CG_T_COMMON
  $tokens = $null; $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_SCRIPT, [ref]$tokens, [ref]$errors)
  if (@($errors).Count -gt 0) { throw "e15-isolation.ps1 does not parse: $($errors[0])" }
  foreach ($function in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($function.Extent.Text)) }
  foreach ($set in $ast.EndBlock.Statements) {
    if ($set -isnot [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
    if ($set.Left.Extent.Text -eq '$Plan') { . ([scriptblock]::Create($set.Extent.Text)); continue }
    try { $value = $set.Right.Expression.SafeGetValue() } catch { continue }
    Set-Variable -Name $set.Left.VariablePath.UserPath -Value $value
  }
  $steps = @(@($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -ceq 'Step' })[0].Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' })[0].PositionalArguments.Value
`;
const environment = (extra) => ({ ...process.env, CG_T_COMMON: path.join(here, 'common.ps1'), CG_T_SCRIPT: script, ...extra });

function psJson(body, extra = {}) {
  const run = spawnSync('powershell.exe', [...arguments_, '-Command', `${load}\n${body} | ConvertTo-Json -Depth 6 -Compress`], { encoding: 'utf8', env: environment(extra), timeout: 60000 });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

const at = (seconds) => new Date(Date.UTC(2027, 0, 5, 10, 0, 0) + seconds * 1000).toISOString();
const change = (seconds, probe, result) => JSON.stringify({ at: at(seconds), from: 'pe', kind: 'change', probe, result, was: null });
const minute = (seconds) => JSON.stringify({ at: at(seconds), from: 'pe', kind: 'minute', results: {} });

test('the guard refuses this host at every step, with the mark\'s reason alone', { skip: skip || existsSync('C:/cg-lab/lab-host.json') }, () => {
  for (const step of ['isolated', 'reboot', 'wsl', 'restore', 'probe']) {
    const run = spawnSync('powershell.exe', [...arguments_, '-File', script, '-ParameterFile', path.join(here, 'lab-params.example.pe.json'), '-Step', step], { encoding: 'utf8', timeout: 60000 });
    assert.equal(run.status, 2, run.stderr);
    assert.match(run.stderr.trim(), new RegExp(`^e15 ${step}: refused: the lab mark C:.cg-lab.lab-host\\.json is absent: this is not a marked lab host$`));
    assert.equal(run.stdout.trim(), '');
  }
});

test('every step says what the operator does; the agent\'s lines and its provider are the agent\'s', { skip }, () => {
  const read = psJson(`[ordered]@{ steps = @($steps); plan = @($Plan.Keys); operator = @($Plan.Values | ForEach-Object { $_[0] }); lines = @($OrderEnded, $Confirmed, $Undone, $RemovedHere, $StateChanged, $BeatSent) }`);
  assert.deepEqual([...read.plan].sort(), [...read.steps].sort());
  assert.ok(read.operator.every(Boolean));
  const source = readdirSync(response, { recursive: true }).filter((name) => name.endsWith('.rs')).map((name) => readFileSync(path.join(response, name), 'utf8')).join('\n');
  for (const line of read.lines) assert.ok(source.includes(`"${line}"`), line);
  const provider = /PROVIDER: u128 = 0x([0-9a-f_]+);/.exec(source)[1].replaceAll('_', '');
  assert.ok(readFileSync(script, 'utf8').replaceAll('-', '').includes(`\\{${provider}\\}`), provider);
});

test('a window is cut, ok, in part, or without data', { skip }, () => {
  const lines = [
    change(0, 'net', 'ok'), change(0, 'echo', 'ok'), change(0, 'peer', 'refused'), change(0, 'held', 'ok'), minute(60), minute(120),
    change(125, 'net', 'error 10013'), change(125, 'echo', 'timeout'), change(150, 'echo', 'ok'), change(151, 'echo', 'timeout'), change(190, 'held', 'timeout'), change(192, 'held', 'ok'), minute(180), minute(240),
    'not a line', JSON.stringify({ kind: 'change', probe: 'net', result: 'ok' }),
  ].join('\n');
  const read = psJson(`
    $lines = @(ConvertFrom-ProbeText $env:CG_T_LINES)
    $zero = ConvertFrom-LabUtc '${at(0)}'
    $of = { param($probe, $from, $to) (Get-ProbeReading -Lines $lines -Probe $probe -From $zero.AddSeconds($from) -To $zero.AddSeconds($to)).Word }
    [ordered]@{
      count = $lines.Count
      before = & $of 'net' 45 120
      cut = & $of 'net' 130 205
      overlap = & $of 'net' 80 155
      oneAnswer = & $of 'echo' 130 205
      onePacketLost = & $of 'held' 130 205
      refusedIsAnAnswer = & $of 'peer' 130 205
      stopped = & $of 'net' 300 375
      begunLate = & $of 'net' -15 60
      unknown = & $of 'dns' 130 205
      nothing = (Get-ProbeReading -Lines $null -Probe 'net' -From $zero -To $zero.AddSeconds(75)).Word
      text = (Get-ProbeReading -Lines $lines -Probe 'echo' -From $zero.AddSeconds(130) -To $zero.AddSeconds(205)).Text
    }`, { CG_T_LINES: lines });
  assert.equal(read.count, 14);
  assert.equal(read.before, 'ok');
  assert.equal(read.cut, 'cut');
  assert.match(read.overlap, /^ok 60\s?% of the time$/);
  assert.match(read.oneAnswer, /^ok 1\s?% of the time$/);
  assert.equal(read.onePacketLost, 'ok');
  assert.match(read.refusedIsAnAnswer, /^ok 0\s?% of the time$/);
  assert.equal(read.stopped, 'no data');
  assert.equal(read.begunLate, 'no data');
  assert.equal(read.unknown, 'no data');
  assert.equal(read.nothing, 'no data');
  assert.equal(read.text, '10:02:05.000 timeout, 10:02:30.000 ok, 10:02:31.000 timeout');
});

test('the agent\'s lines say what the host is', { skip }, () => {
  const line = (seconds, message, fields) => JSON.stringify({ timestamp: at(seconds), level: 'INFO', fields: { message, ...fields } });
  const order = (seconds, action, outcome) => line(seconds, 'an order ended', { command_id: 'c', action, outcome });
  const cases = {
    none: [],
    isolated: [order(1, 'isolate', 'done'), order(5, 'kill', 'done')],
    failed: [order(1, 'isolate', 'failed')],
    released: [order(1, 'isolate', 'done'), order(9, 'release', 'done')],
    here: [order(1, 'isolate', 'done'), line(9, "the isolation's filters were removed on the host", { isolation: 'released_locally' })],
    undone: [order(1, 'isolate', 'done'), line(301, 'the server did not answer under the isolation: it was undone', { isolation: 'undone' })],
    again: [order(1, 'release', 'done'), order(9, 'isolate', 'done')],
  };
  const read = psJson(`
    $cases = ConvertFrom-Json $env:CG_T_CASES
    $words = [ordered]@{}
    foreach ($case in $cases.PSObject.Properties) {
      $word = Get-IsolationWord (@($case.Value) | ForEach-Object { if ($_) { ConvertFrom-LabAgentLine -Line $_ -File 'agent.jsonl' } })
      $words[$case.Name] = "$($word.Word) $(Format-LabUtc $word.Time)".Trim()
    }
    $words`, { CG_T_CASES: JSON.stringify(cases) });
  const when = (seconds) => at(seconds).replace('.000Z', '.0000000Z');
  assert.deepEqual(read, {
    none: 'none', isolated: `isolated ${when(1)}`, failed: 'none', released: `none ${when(9)}`,
    here: `released_locally ${when(9)}`, undone: `undone ${when(301)}`, again: `isolated ${when(9)}`,
  });
});

test('the filters, the hosts file, the tunnel\'s file and its log', { skip }, () => {
  const read = psJson(`
    [ordered]@{
      some = Measure-FilterText '<x>Microsoft Corporation</x><providerKey>{0FCE98A8-e1c4-4bb0-825d-b6062b95d907}</providerKey>'
      none = Measure-FilterText '<x>Microsoft Corporation</x>'
      unread = Measure-FilterText ''
      hosts = Set-HostsAddress $env:CG_T_HOSTS 'cyberguard.cglab.internal' '10.99.126.1'
      noName = [string](Set-HostsAddress "127.0.0.1 localhost" 'cyberguard.cglab.internal' '10.99.126.1')
      vpn = Set-VpnRemote "client\`nremote downloads.cglab.internal 1194\`nremote-cert-tls server" '192.168.43.7'
      noRemote = [string](Set-VpnRemote 'client' '192.168.43.7')
      tunnel = Get-TunnelServer "PUSH: Received control message: 'PUSH_REPLY,route-gateway 10.99.126.1,topology subnet,ping 10'"
      noTunnel = [string](Get-TunnelServer 'TCP: connect to [AF_INET]192.168.43.7:1194 failed')
    }`, { CG_T_HOSTS: '# 1.1.1.1 cyberguard.cglab.internal\r\n192.168.43.7 cyberguard.cglab.internal\r\n192.168.43.7 downloads.cglab.internal\r\n192.168.43.8 old-cyberguard.cglab.internal\r\n' });
  assert.equal(read.some, 1);
  assert.equal(read.none, 0);
  assert.equal(read.unread, -1);
  assert.equal(read.hosts, '# 1.1.1.1 cyberguard.cglab.internal\r\n10.99.126.1 cyberguard.cglab.internal\r\n192.168.43.7 downloads.cglab.internal\r\n192.168.43.8 old-cyberguard.cglab.internal\r\n');
  assert.equal(read.noName, '');
  assert.equal(read.vpn, 'client\nremote 192.168.43.7 1194\nremote-cert-tls server');
  assert.equal(read.noRemote, '');
  assert.equal(read.tunnel, '10.99.126.1');
  assert.equal(read.noTunnel, '');
});

// The script's own end, with its steps and every command that touches Windows replaced; the time a
// wait takes is counted, not spent.
test('restore waits for a startup task at work, within a bound, and the task says when it is done', { skip }, () => {
  const folder = mkdtempSync(path.join(tmpdir(), 'cg-lab-e15-'));
  const main = (step, phase, minutes, { extra = '', ordered = 240, booted = 200 } = {}) => psJson(`
    $calls = New-Object System.Collections.Generic.List[string]
    $script:Lab = [pscustomobject]@{ DryRun = $false; Evidence = $null; Params = [pscustomobject]@{}; Pending = @{}; Unwritten = @{} }
    $Live = $env:CG_T_DIR; $StatePath = Join-Path $Live 'state.json'; $NowPath = Join-Path $Live 'now.txt'
    $Step = '${step}'; $startup = @('probe', 'resume') -contains $Step
    $script:Clock = 0
    # The startup task works for so many minutes; the restart was ordered, and Windows started, so
    # many seconds ago.
    $began = [DateTime]::UtcNow
    $State = [pscustomobject]@{ labHost = [Environment]::MachineName; phase = '${phase}'; actedUtc = Format-LabUtc $began.AddSeconds(-${ordered}) }
    Save-State
    function Write-Host { }
    function Start-Sleep { param($Seconds, $Milliseconds) $script:Clock += $Milliseconds / 1000 }
    function Wait-LabCondition { param($Describe, $Condition, $TimeoutSeconds, $IntervalSeconds)
      $script:Clock = 0
      while (-not (& $Condition)) { $script:Clock += $IntervalSeconds; if ($script:Clock -ge $TimeoutSeconds) { break } }
      $calls.Add("waited $($script:Clock) s") }
    function Get-ScheduledTask { param($TaskName, $ErrorAction)
      if ($script:Clock -lt 60 * ${minutes}) { return [pscustomobject]@{ State = 'Running' } }
      if ($script:Clock -lt 1800 -and ${minutes} -gt 0) { $State.phase = 'ready'; Save-State } }
    function Get-CimInstance { param($ClassName) [pscustomobject]@{ LastBootUpTime = $began.AddSeconds(-${booted}).ToLocalTime() } }
    foreach ($name in 'Invoke-Restore', 'Invoke-Released', 'Invoke-Resume', 'Remove-Task') { Set-Item -Path "function:$name" -Value ([scriptblock]::Create('$calls.Add(("' + $name + ' $args").Trim())')) }
    function Start-LabSign { param($Folder, $Name) $calls.Add("sign $Name in phase $((Read-State).phase)") }
    function Save-LabEvents { param($Label, $SinceUtc) $calls.Add('events'); @{ power = @{ events = @(); error = 'NoMatchingEventsFound,x' } } }
    function Read-LabAgentLog { param($SinceUtc, $Label) }
    function Show-Results { $script:Summary = '9 readings, 1 not as expected' }
    function Exit-Lab { param($Code, $Message) $calls.Add("exit $Code $Message".Trim()); [ordered]@{ calls = @($calls); phase = (Read-State).phase; window = $(if (Test-Path -LiteralPath $NowPath) { [System.IO.File]::ReadAllText($NowPath) }) } | ConvertTo-Json -Compress | ForEach-Object { [Console]::Out.WriteLine($_) }; exit 0 }
    ${extra}
    $try = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })
    if ($try.Count -ne 1) { throw 'the script has one try at its end' }
    $stepBegan = $began
    . ([scriptblock]::Create($try[0].Extent.Text)); $null`, { CG_T_DIR: folder });
  try {
    // It works for 8 minutes more: restore begins after it, whatever the operator typed before.
    assert.deepEqual(main('restore', 'msiexec-acted', 8).calls, ['waited 480 s', 'Invoke-Restore', 'events', 'exit 0']);
    assert.deepEqual(main('released', 'reboot-acted', 8).calls, ['waited 480 s', 'Invoke-Released', 'events', 'exit 0']);
    // One that never ends holds restore for 30 minutes alone, and the other steps stop.
    assert.deepEqual(main('restore', 'msiexec-acted', 600).calls, ['waited 1800 s', 'Invoke-Restore', 'events', 'exit 0']);
    assert.match(main('released', 'reboot-acted', 600).calls.join('; '), /^waited 1800 s; exit 1 the step before did not finish \(reboot-acted\)\. PE may be cut/);
    // One that died, or never began, is not waited for.
    assert.deepEqual(main('restore', 'msiexec-acted', 0).calls, ['waited 0 s', 'Invoke-Restore', 'events', 'exit 0']);
    assert.deepEqual(main('restore', 'ready', 8).calls, ['Invoke-Restore', 'events', 'exit 0']);
    // Neither is restore run in the seconds before the restart, nor before the task had time to begin.
    assert.equal(main('restore', 'msiexec-acted', 0, { ordered: 10, booted: 90000 }).calls[0], 'waited 1800 s');
    assert.equal(main('restore', 'msiexec-acted', 0, { ordered: 60, booted: 20 }).calls[0], 'waited 1800 s');

    // The task keeps its evidence first, and only then says it is done.
    rmSync(path.join(folder, 'now.txt'), { force: true });
    const done = main('resume', 'msiexec-acted', 0);
    assert.deepEqual(done.calls, ['Invoke-Resume', 'events', 'sign cg-e15-done.exe in phase ready', 'Remove-Task CG-Lab-E15-Resume', 'exit 0']);
    assert.match(done.window, /^\d\d:\d\d {2}DONE: 9 readings, 1 not as expected\. The next one is -Step restore\.\r\n$/);
    rmSync(path.join(folder, 'now.txt'), { force: true });
    const failed = main('resume', 'reboot-acted', 0, { extra: "function Invoke-Resume { throw 'no way' }" });
    assert.deepEqual(failed.calls, ['sign cg-e15-done.exe in phase ready', 'Remove-Task CG-Lab-E15-Resume', 'exit 1 the step failed. PE may be cut from the network: run -Step restore']);
    assert.match(failed.window, /STOPPED: the step failed\. Say it in the chat, then run -Step restore\./);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});

test('prepare, uninstall and msiexec refuse before they act unless the installed version is the file\'s', { skip }, () => {
  const read = psJson(`
    $all = [ordered]@{}
    $products = @{ newer = @('0.10.1', '0.10.1'); older = @('0.10.0', '0.10.0'); both = @('0.10.0', '0.10.1'); none = @() }
    function Get-LabInstalledProducts { foreach ($version in $products[$case]) { [ordered]@{ displayVersion = $version } } }
    # The usage's check is Enter-Lab's argument, which it runs before any action.
    $enter = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Enter-Lab' }, $false))[0]
    $usage = [scriptblock]::Create($enter.CommandElements[$enter.CommandElements.Count - 1].ScriptBlock.Extent.Text.Trim('{', '}'))
    function Get-LabConsoleRefusal { }
    $FilesDir = 'C:/cg-lab/e15'.Replace('/', [string][char]92); $NetAddress = '1.1.1.1'; $needed = @()
    foreach ($case in 'newer', 'older', 'both', 'none') { $all[$case] = [ordered]@{}; foreach ($Step in $steps) { $all[$case][$Step] = "$(& $usage ([pscustomobject]@{ version = '0.10.1' }))" } }
    $all`);
  const guarded = ['prepare', 'uninstall', 'msiexec'];
  for (const [name, installed] of [['newer', null], ['older', '0.10.0'], ['both', '0.10.0, 0.10.1'], ['none', '']]) {
    for (const [step, why] of Object.entries(read[name])) {
      if (installed === null || !guarded.includes(step)) assert.equal(why, '', `${name} ${step}`);
      else assert.ok(why.startsWith(`this step needs the agent 0.10.1 installed, and this computer has '${installed}'`), `${name} ${step}: ${why}`);
    }
  }
  // What the startup task needs is there before the restart: the setup is copied before the removal.
  const text = readFileSync(script, 'utf8');
  const step = text.slice(text.indexOf('function Invoke-Msiexec'), text.indexOf('function Invoke-Restore'));
  assert.ok(step.indexOf('Get-Setup') > 0 && step.indexOf('Get-Setup') < step.indexOf('Enter-Isolation'));
});

test('PE\'s probe and the peer, over loopback: each sees the other come and go', { skip }, async () => {
  const folder = mkdtempSync(path.join(tmpdir(), 'cg-e15-'));
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const peers = [];
  try {
    const free = async () => {
      const server = net.createServer().listen(0, '127.0.0.1');
      await once(server, 'listening');
      const { port } = server.address();
      server.close();
      return port;
    };
    const port = await free();
    const peerScript = path.join(here, '..', 'peer', 'e15-peer.mjs');
    const file = path.join(folder, 'probe.jsonl');
    // PE is 127.0.0.1 and H1 127.0.0.2, so that both listen on one port, and each connects from
    // 127.0.0.1. No name is asked of any resolver: nothing answers on loopback's port 53.
    const probe = spawn('powershell.exe', [...arguments_, '-Command', `${load}
      $Port = ${port}; $ServerPort = ${await free()}; $NetAddress = '127.0.0.1'; $NetAddress6 = '::1'
      $ListenAddress = [System.Net.IPAddress]::Loopback; $ProbeFile = $env:CG_T_PROBE; $StopFile = "$ProbeFile.stop"
      $State = [pscustomobject]@{ peer = '127.0.0.2'; resolver = '127.0.0.1' }
      Invoke-Probe`], { env: environment({ CG_T_PROBE: file }) });
    let failed = '';
    probe.stderr.on('data', (data) => { failed += data; });
    const ended = once(probe, 'exit');
    const read = () => (existsSync(file) ? readFileSync(file, 'utf8') : '').split('\n').filter(Boolean).map((line) => JSON.parse(line));
    const results = (name) => read().filter((line) => line.probe === name).map((line) => line.result);
    const until = async (what, condition) => {
      for (let i = 0; !condition(); i += 1) {
        assert.ok(i < 150, `${what}: ${JSON.stringify(read())} ${failed}`);
        await wait(100);
      }
    };
    await until('the probe runs without a peer', () => results('inbound').at(-1) === 'none' && results('echo').at(-1) === 'ok');
    assert.notEqual(results('out-peer').at(-1), 'ok');
    const out = path.join(folder, 'peer.jsonl');
    const peer = spawn(process.execPath, [peerScript, '--pe', '127.0.0.1', '--listen', '127.0.0.2', '--port', String(port), '--out', out], { stdio: 'ignore' });
    peers.push(peer);
    await until('both sides connect', () => ['inbound', 'out-peer', 'held'].every((name) => results(name).at(-1) === 'ok'));
    // The held connection stays open: its lines came back, round after round.
    const since = results('held').length;
    await wait(3000);
    assert.equal(results('held').length, since, JSON.stringify(read()));
    writeFileSync(`${out}.stop`, '');
    await once(peer, 'exit');
    await until('the peer is gone', () => ['inbound', 'out-peer', 'held'].every((name) => results(name).at(-1) !== 'ok'));
    writeFileSync(`${file}.stop`, '');
    const [code] = await ended;
    assert.equal(code, 0, failed);
    assert.equal(read()[0].kind, 'start');
    assert.match(read()[0].at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
    assert.ok(readFileSync(out, 'utf8').includes('"probe":"tcp","result":"ok"'));
  } finally {
    for (const peer of peers) peer.kill();
    writeFileSync(path.join(folder, 'probe.jsonl.stop'), '');
    await wait(1500);
    rmSync(folder, { recursive: true, force: true });
  }
});
