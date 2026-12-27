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
  for (const step of ['isolated', 'reboot', 'wsl', 'wsl-back', 'by-hand', 'restore', 'probe']) {
    const run = spawnSync('powershell.exe', [...arguments_, '-File', script, '-ParameterFile', path.join(here, 'lab-params.example.pe.json'), '-Step', step], { encoding: 'utf8', timeout: 60000 });
    assert.equal(run.status, 2, run.stderr);
    assert.match(run.stderr.trim(), new RegExp(`^e15 ${step}: refused: the lab mark C:.cg-lab.lab-host\\.json is absent: this is not a marked lab host$`));
    assert.equal(run.stdout.trim(), '');
  }
});

test('every step says what the operator does; the agent\'s lines and its provider are the agent\'s', { skip }, () => {
  const read = psJson(`[ordered]@{ steps = @($steps); plan = @($Plan.Keys); operator = @($Plan.Values | ForEach-Object { $_[0] }); lines = @($OrderEnded, $Confirmed, $Undone, $RemovedHere, $StateChanged, $BeatSent, $WslOff) }`);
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

test('a refusal by the policy is told from another failure, and WSL\'s lines are counted', { skip }, () => {
  const wsl = (seconds) => JSON.stringify({ at: at(seconds), from: 'h1', kind: 'wsl', n: seconds });
  const read = psJson(`
    $lines = @(ConvertFrom-ProbeText $env:CG_T_LINES)
    $zero = ConvertFrom-LabUtc '${at(0)}'
    [ordered]@{
      refused = Get-StartWord -1 'This program is blocked by group policy. Error code: Wsl/ERROR_ACCESS_DISABLED_BY_POLICY'
      started = Get-StartWord 0 'cg-e15-started'
      other = Get-StartWord 1 'Error code: Wsl/Service/E_UNEXPECTED'
      before = Measure-HoldLine $lines $zero $zero.AddSeconds(3)
      after = Measure-HoldLine $lines $zero.AddSeconds(8) $zero.AddSeconds(80)
      nothing = Measure-HoldLine @() $zero $zero.AddSeconds(80)
    }`, { CG_T_LINES: [wsl(0), wsl(1), wsl(2), change(2, 'tcp', 'timeout'), wsl(3), minute(60)].join('\n') });
  assert.deepEqual(read, { refused: 'refused by a policy', started: 'started', other: 'exit 1', before: 4, after: 0, nothing: 0 });
});

test('WSL\'s policy, its record, its machine and the runbook\'s command are the product\'s', { skip }, () => {
  const text = readFileSync(script, 'utf8').replaceAll('\r', '');
  const product = readFileSync(path.join(response, 'response', 'wsl_policy.rs'), 'utf8');
  for (const [name, key] of [['POLICY', 'SOFTWARE\\Policies\\WSL'], ['RECORD', 'SOFTWARE\\CyberGuard\\Agent\\Isolation']]) {
    assert.ok(product.includes(`const ${name}: &str = r"${key}";`), name);
    assert.ok(text.includes(`-LiteralPath 'HKLM:\\${key}'`), key);
  }
  assert.ok(product.includes('const MACHINE: &str = "vmmemWSL";') && text.includes("Get-Process -Name 'vmmemWSL'"));
  const runbook = readFileSync(path.join(here, '..', '..', '..', 'docs', 'operations', 'response.md'), 'utf8').replaceAll('\r', '');
  const command = /<!-- response: wsl-give-back -->\n\n```powershell\n([\s\S]*?)\n```/.exec(runbook)[1];
  const own = /^function Invoke-GiveBack \{\n([\s\S]*?)\n\}$/m.exec(text)[1].split('\n').map((line) => line.replace(/^ {4}/, '')).join('\n');
  assert.equal(own, command);
});

// The steps that read WSL, one after another, on a Windows that is made up: what an isolation and its
// ends do to WSL is replaced, and so is every command.
function wslSteps(extra = '') {
  return psJson(`
    $script:Lab = [pscustomobject]@{ DryRun = $false; Evidence = 'none'; Params = [pscustomobject]@{}; Pending = @{}; Unwritten = @{} }
    $results = New-Object System.Collections.Generic.List[object]; $calls = New-Object System.Collections.Generic.List[string]
    $W = @{ policy = 'absent; no record'; machine = $false; from = [DateTime]::UtcNow; installed = $true }
    $State = [pscustomobject]@{ peer = '192.0.2.1'; phase = 'ready'; actedUtc = Format-LabUtc ([DateTime]::UtcNow); preparedUtc = Format-LabUtc ([DateTime]::UtcNow); baseline = @(); windows = @(); wslConfig = $null; guest = $false; guestBaseline = @(); wslPolicy = $null }
    $FilesDir = $env:CG_T_DIR; $NetAddress = '1.1.1.1'; $Port = 47815; $StatePath = 'none'; $ProbeFile = 'none'; $NowPath = 'none'; $Live = $env:CG_T_DIR
    [System.IO.File]::WriteAllText((Join-Path $FilesDir 'rootfs.tar.gz'), '')
    function Isolate { $W.policy = '0; a record'; $W.machine = $false; $W.from = [DateTime]::UtcNow; return $W.from }
    function Free { $W.policy = 'absent; no record' }
    function Write-LabLog { }
    function Show-Line { }
    function Save-State { }
    function Set-GuestNetwork { }
    function Remove-Guest { $State.guest = $false }
    function Add-SignedIn { }
    function Wait-Beat { }
    function Get-Setup { }
    function Show-Waiting { }
    function Confirm-Network { param($Label) $calls.Add("network $Label") }
    function Measure-Cut { param($Label) $calls.Add("cut $Label") }
    function Get-FilterCount { return 0 }
    function Get-LabInstalledProducts { @{ key = '{00000000-0000-0000-0000-000000000000}'; bundleCachePath = $null } }
    function Get-LabService { [pscustomobject]@{ Exists = $W.installed; State = 'Running' } }
    function Stop-LabService { $calls.Add('service stopped') }
    function Start-LabService { $calls.Add('service started') }
    function Stop-Step { param($Why) throw "stopped: $Why" }
    function Restart-Pc { param($Phase) $calls.Add("restart $Phase"); $State.phase = $Phase }
    function Get-CimInstance { [pscustomobject]@{ LastBootUpTime = (Get-Date).AddSeconds(-30) } }
    function Read-LabSharedBytes { return , ([byte[]]@()) }
    function ConvertFrom-ProbeText { [pscustomobject]@{ Time = [DateTime]::UtcNow.AddSeconds(60); Kind = 'start'; Probe = ''; Result = '' } }
    function Wait-LabCondition { param($Describe, $Condition, $TimeoutSeconds, $IntervalSeconds) if (& $Condition) { return 1.0 } }
    function Add-LabResult { param($Name, $Observed, $Expected, $Note)
      $off = $PSBoundParameters.ContainsKey('Expected') -and @($Expected | ForEach-Object { "$_" }) -notcontains "$Observed"
      $results.Add([pscustomobject]@{ name = $Name; observed = "$Observed"; off = $off }) }
    function Get-WslPolicy { return $W.policy }
    function Test-WslMachine { return $W.machine }
    function Invoke-GiveBack { $calls.Add('the runbook'); Free; 'WSL is allowed again.'; 'The record was removed.' }
    function Invoke-Setup { param($Action) $calls.Add("setup $Action"); $W.installed = $Action -eq 'install'; if ($Action -eq 'uninstall') { Free } }
    function Enter-Isolation { param($Label, [switch]$Vpn) $calls.Add("isolated $Label"); return (Isolate) }
    function Wait-Order { param($Order) $calls.Add("order $Order"); Free; return [DateTime]::UtcNow }
    function Find-AgentLine { param([string[]]$Message, $Since)
      $line = { param($text, $fields) ConvertFrom-LabAgentLine -File 'agent.jsonl' -Line (ConvertTo-Json -Compress -Depth 4 -InputObject @{ timestamp = Format-LabUtc $W.from; level = 'INFO'; fields = (@{ message = $text } + $fields) }) }
      if ($Message -contains $WslOff -and $W.policy -like '0;*') { & $line $WslOff @{} }
      if ($Message -contains $StateChanged -and $W.policy -like '0;*') { & $line $StateChanged @{ isolation = 'isolated'; every_filter = $true } } }
    function Start-Sleep { }
    function Get-Peer { [pscustomobject]@{ Offset = [TimeSpan]::Zero; Lines = @(1..4 | ForEach-Object { [pscustomobject]@{ Time = [DateTime]::UtcNow; Kind = 'wsl' } }) } }
    function Start-Process { param($FilePath, $ArgumentList, $WindowStyle, [switch]$PassThru)
      $calls.Add("hold $($ArgumentList -replace '^.*/')"); $W.machine = $true
      $held = [pscustomobject]@{ Handle = 1 }
      Add-Member -InputObject $held -MemberType ScriptMethod -Name WaitForExit -Value { return (-not $W.machine) }
      return $held }
    function Invoke-LabNative { param($Name, $FilePath, $Arguments, $TimeoutSeconds)
      $run = [pscustomobject]@{ ExitCode = 0; Stdout = @(); Stderr = @() }
      $off = $W.policy -like '0;*'
      if ($Name -eq 'release-isolation') { Free }
      if ($Name -eq 'msiexec') { $W.installed = $false }
      if ($Name -eq 'wsl-start') { if ($off) { $run.ExitCode = -1; $run.Stdout = @('Error code: Wsl/ERROR_ACCESS_DISABLED_BY_POLICY') } else { $run.Stdout = @('cg-e15-started') } }
      if ($Name -eq 'wsl-probe' -and -not $off) { $run.Stdout = @('mode mirrored', 'tcp-net ok', 'tcp-peer ok', 'dns-net ok', 'echo ok'); $W.machine = $true }
      return $run }
    $script:CgAgentExe = $env:CG_T_COMMON
    ${extra}
    $leaks = @(foreach ($name in 'Invoke-Wsl', 'Invoke-Resume', 'Invoke-WslBack', 'Invoke-Uninstall', 'Invoke-Msiexec', 'Invoke-Resume', 'Invoke-ByHand') { $calls.Add("- $name"); & $name })
    [ordered]@{ off = @($results | Where-Object { $_.off } | ForEach-Object { "$($_.name): $($_.observed)" }); names = @($results | ForEach-Object { $_.name }); calls = @($calls); leaks = $leaks.Count
      windows = @($State.windows | Where-Object { $_.hold } | ForEach-Object { "$($_.label): $($_.hold), $([int]((ConvertFrom-LabUtc $_.to) - (ConvertFrom-LabUtc $_.from)).TotalSeconds)" }) }`, { CG_T_DIR: mkdtempIn() });
}
const made = [];
const mkdtempIn = () => { made.push(mkdtempSync(path.join(tmpdir(), 'cg-e15-wsl-'))); return made.at(-1); };

test('WSL is read before each order, while isolated and after every end, in the amendment\'s order', { skip }, (t) => {
  t.after(() => made.forEach((folder) => rmSync(folder, { recursive: true, force: true })));
  const read = wslSteps();
  assert.deepEqual(read.off, []);
  assert.equal(read.leaks, 0, 'no step writes to the pipeline');
  assert.deepEqual(read.calls, [
    '- Invoke-Wsl', 'hold guest-hold.sh 192.0.2.1 47815', 'isolated wsl', 'cut wsl, isolated', 'restart wsl-acted',
    '- Invoke-Resume', 'cut restarted while isolated',
    '- Invoke-WslBack', 'order release', 'network released from the server', 'hold guest-hold.sh 192.0.2.1 47815', 'isolated released on the host', 'service stopped', 'network released on the host', 'service started',
    '- Invoke-Uninstall', 'hold guest-hold.sh 192.0.2.1 47815', 'isolated uninstall', 'cut before the uninstallation', 'setup uninstall', 'network uninstalled while isolated', 'setup install',
    '- Invoke-Msiexec', 'hold guest-hold.sh 192.0.2.1 47815', 'isolated msiexec', 'cut before msiexec', 'cut removed with msiexec', 'restart msiexec-acted',
    '- Invoke-Resume', 'network restarted after msiexec',
    '- Invoke-ByHand', 'the runbook', 'setup install',
  ]);
  for (const label of ['wsl', 'restarted while isolated', 'released on the host', 'uninstall', 'msiexec', 'removed with msiexec and restarted']) {
    assert.ok(read.names.includes(`${label}: a start of WSL`), label);
  }
  for (const label of ['released from the server', 'released on the host', 'uninstalled while isolated', "after the runbook's command"]) {
    assert.ok(read.names.includes(`${label}: a start of WSL`) && read.names.includes(`WSL, ${label}: tcp-net`), label);
  }
  assert.equal(read.windows.length, 8);
  assert.ok(read.windows.every((window, i) => window.includes(i % 2 ? 'after the order: none' : 'before the order: some')), read.windows.join('; '));
});

test('no order is asked for before WSL\'s connection reaches H1', { skip }, (t) => {
  t.after(() => made.forEach((folder) => rmSync(folder, { recursive: true, force: true })));
  const early = wslSteps(`
    function Get-Peer { }
    foreach ($name in 'Invoke-Resume', 'Invoke-WslBack', 'Invoke-Uninstall', 'Invoke-Msiexec', 'Invoke-ByHand') { Set-Item -Path "function:$name" -Value { } }
    function Stop-Step { param($Why) $calls.Add("stopped: $Why"); throw 'end' }
    function Invoke-Early { Start-Hold 'wsl'; [void](Enter-Isolation 'wsl') }
    function Invoke-Wsl { try { Invoke-Early } catch { if ("$_" -ne 'end') { throw } } }`);
  assert.deepEqual(early.calls.slice(0, 3), ['- Invoke-Wsl', 'hold guest-hold.sh 192.0.2.1 47815', "stopped: WSL's connection does not reach H1, so nothing could be read of its end (wsl)"]);
});

test('prepare forgets no run that was not undone', { skip }, () => {
  const said = psJson(`
    function Exit-Lab { param($Code, $Message) throw "exit $Code $Message" }
    function Save-LabMachine { throw 'went on' }
    function Get-LabParam { }
    $all = foreach ($case in 'guest', 'config', 'undone', 'none') {
      $State = switch ($case) {
        'guest' { [pscustomobject]@{ wslConfig = $null; guest = $true } }
        'config' { [pscustomobject]@{ wslConfig = 'a file'; guest = $false } }
        'undone' { [pscustomobject]@{ wslConfig = $null; guest = $false } }
        'none' { $null }
      }
      try { Invoke-Prepare } catch { "$_" }
    }
    [ordered]@{ all = @($all) }`).all;
  const refused = 'exit 1 a run before this one was not undone: run -Step restore first';
  assert.deepEqual(said, [refused, refused, 'went on', 'went on']);
});

test('a WSL that goes on, or that does not come back, is said', { skip }, (t) => {
  t.after(() => made.forEach((folder) => rmSync(folder, { recursive: true, force: true })));
  const on = wslSteps("function Isolate { $W.from = [DateTime]::UtcNow; return $W.from }; function Invoke-WslBack { }; function Invoke-ByHand { }").off.join('; ');
  for (const part of ["wsl: WSL's machine runs after the order: True", 'wsl: the agent says that WSL is off within 2 minutes and a heartbeat: False', "wsl: WSL's policy and the isolation's record: absent; no record", 'wsl: what the agent says the host is: no line: partial', 'wsl: a start of WSL: started']) assert.ok(on.includes(part), `${part} in ${on}`);
  const stays = wslSteps('function Free { }').off.join('; ');
  for (const part of ["released from the server: WSL's policy and the isolation's record: 0; a record", 'WSL, released from the server: tcp-net: no data', "WSL, after the runbook's command: tcp-net: no data"]) assert.ok(stays.includes(part), `${part} in ${stays}`);
});

// The script's own end, with its steps and every command that touches Windows replaced; the time a
// wait takes is counted, not spent.
test('restore waits for a startup task at work, within a bound, and the task says when it is done', { skip }, () => {
  const folder = mkdtempSync(path.join(tmpdir(), 'cg-lab-e15-'));
  const main = (step, phase, minutes, { extra = '', ordered = 240, booted = 200, guest = false } = {}) => psJson(`
    $calls = New-Object System.Collections.Generic.List[string]
    $script:Lab = [pscustomobject]@{ DryRun = $false; Evidence = $null; Params = [pscustomobject]@{}; Pending = @{}; Unwritten = @{} }
    $Live = $env:CG_T_DIR; $StatePath = Join-Path $Live 'state.json'; $NowPath = Join-Path $Live 'now.txt'
    $Step = '${step}'; $startup = @('probe', 'resume') -contains $Step
    $script:Clock = 0
    # The startup task works for so many minutes; the restart was ordered, and Windows started, so
    # many seconds ago.
    $began = [DateTime]::UtcNow
    $State = [pscustomobject]@{ labHost = [Environment]::MachineName; phase = '${phase}'; actedUtc = Format-LabUtc $began.AddSeconds(-${ordered}); guest = $${guest} }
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
    for (const [phase, guest, next] of [['reboot-acted', false, 'released'], ['wsl-acted', true, 'wsl-back'], ['msiexec-acted', true, 'by-hand']]) {
      rmSync(path.join(folder, 'now.txt'), { force: true });
      assert.ok(main('resume', phase, 0, { guest }).window.includes(`The next one is -Step ${next}.`), next);
    }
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
    // What a distribution of PE's sends reaches the script's own reading of the peer's lines.
    const guest = net.connect({ host: '127.0.0.2', port });
    await once(guest, 'connect');
    guest.write('wsl 0\nwsl 1\nwsl 2\n');
    await wait(500);
    const lines = psJson(`
      function Write-LabLog { }
      $Port = ${port}; $State = [pscustomobject]@{ peer = '127.0.0.2' }; $peer = Get-Peer
      [ordered]@{ held = Measure-HoldLine $peer.Lines ([DateTime]::UtcNow.AddSeconds(-30) + $peer.Offset) ([DateTime]::MaxValue); near = [math]::Abs($peer.Offset.TotalSeconds) -lt 5 }`);
    guest.destroy();
    assert.deepEqual(lines, { held: 3, near: true });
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
