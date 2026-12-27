// E15's peer, on the development host, over loopback alone: its lines, their order, what each answer
// is called, and what it says to PE's script.
//
//   node --test harness/lab/peer/e15-peer.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { connect, echo, InOrder, listener, Tally } from './e15-peer.mjs';

const script = fileURLToPath(new URL('./e15-peer.mjs', import.meta.url));
const at = (seconds) => Date.UTC(2027, 0, 5, 10, 0, 0) + seconds * 1000;
const stamp = (seconds) => new Date(at(seconds)).toISOString();

async function listening(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

// Sends one text and returns all that comes back until the other end closes.
async function ask(port, text) {
  const socket = net.connect(port, '127.0.0.1');
  let said = '';
  socket.on('data', (data) => { said += data; });
  socket.on('error', () => {});
  socket.write(text);
  // Not once(): it rejects on the reset with which a refused line may end.
  await new Promise((resolve) => socket.on('close', resolve));
  return said;
}

test('a line per change of a result, and one per minute with the counts', () => {
  const tally = new Tally('h1');
  const lines = [];
  for (let second = 0; second <= 61; second += 1) lines.push(...tally.add('tcp', second < 30 ? 'ok' : 'timeout', at(second), 5));
  assert.deepEqual(lines, [
    { at: stamp(0), from: 'h1', kind: 'change', probe: 'tcp', result: 'ok', was: null, ms: 5 },
    { at: stamp(30), from: 'h1', kind: 'change', probe: 'tcp', result: 'timeout', was: 'ok', ms: 5 },
    { at: stamp(60), from: 'h1', kind: 'minute', results: { tcp: { ok: 30, timeout: 30 } } },
  ]);
  assert.equal(stamp(30), '2027-01-05T10:00:30.000Z');
});

test('results come in the order the attempts began, not the order they ended', async () => {
  const taken = [];
  const order = new InOrder((...ended) => taken.push(ended));
  const wait = (ms, result) => () => new Promise((resolve) => setTimeout(resolve, ms, result));
  await Promise.all([order.run(wait(60, 'timeout')), order.run(wait(5, 'ok')), order.run(wait(20, 'refused'))]);
  assert.deepEqual(taken.map(([result]) => result), ['timeout', 'ok', 'refused']);
  assert.ok(taken[0][1] <= taken[1][1] && taken[1][1] <= taken[2][1]);
  assert.ok(taken[0][2] >= 50 && taken[1][2] < taken[0][2]);
});

test('a connection is ok or refused, and an echo is told from an unreachable', async () => {
  const server = net.createServer((socket) => socket.destroy());
  const port = await listening(server);
  assert.equal(await connect('127.0.0.1', port), 'ok');
  server.close();
  await once(server, 'close');
  assert.equal(await connect('127.0.0.1', port), 'refused');
  if (process.platform === 'win32') assert.equal(await echo('127.0.0.1'), 'ok');
});

test('the listener echoes, gives its lines, and answers nothing else', async (t) => {
  const lines = [0, 30].map((second) => JSON.stringify({ at: stamp(second), from: 'h1', kind: 'change', probe: 'tcp', result: 'ok', was: null }));
  const written = [];
  const server = listener('127.0.0.1', lines, (line) => written.push(line));
  t.after(() => server.close());
  const port = await listening(server);
  const [echoed, now, ...rest] = (await ask(port, 'echo 1\nlines\n')).trim().split('\n');
  assert.equal(echoed, 'echo 1');
  assert.equal(JSON.parse(now).kind, 'now');
  assert.deepEqual(rest, lines);
  // WSL's connection: each line is written down, nothing comes back, and another form ends it.
  assert.equal(await ask(port, 'wsl 0\nwsl 1\nwsl x\nwsl 2\n'), '');
  assert.deepEqual(written.map(({ from, kind, n }) => [from, kind, n]), [['h1', 'wsl', 0], ['h1', 'wsl', 1]]);
  assert.equal(await ask(port, 'GET / HTTP/1.1\r\n\r\n'), '');
  assert.equal(await ask(port, 'x'.repeat(500)), '');
  // Any other machine is closed without a word.
  const other = listener('192.0.2.7', lines);
  t.after(() => other.close());
  assert.equal(await ask(await listening(other), 'echo 1\n'), '');
});

test('it runs, writes its file and ends at the stop file; a wrong option is refused', async () => {
  for (const [args, reason] of [
    [[], /--pe is not/],
    [['--pe', '127.0.0.1', '--listen', '0.0.0.0'], /--listen is not/],
    [['--pe', '127.0.0.1', '--listen', '127.0.0.1'], /--out is not/],
  ]) {
    const refused = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });
    assert.equal(refused.status, 2);
    assert.match(refused.stderr, reason);
  }
  const folder = mkdtempSync(path.join(tmpdir(), 'cg-e15-peer-'));
  try {
    const out = path.join(folder, 'peer.jsonl');
    const spare = net.createServer();
    const port = await listening(spare);
    spare.close();
    await once(spare, 'close');
    // PE is this host here, so the peer reaches its own listener.
    const peer = spawn(process.execPath, [script, '--pe', '127.0.0.1', '--listen', '127.0.0.1', '--port', String(port), '--out', out], { stdio: 'ignore' });
    await new Promise((resolve) => setTimeout(resolve, 2500));
    writeFileSync(`${out}.stop`, '');
    const [code] = await once(peer, 'exit');
    assert.equal(code, 0);
    const lines = readFileSync(out, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(lines[0].kind, 'start');
    assert.ok(lines.some((line) => line.probe === 'tcp' && line.result === 'ok'));
    for (const line of lines) assert.match(line.at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});
