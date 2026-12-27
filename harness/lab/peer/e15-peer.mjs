// E15's peer (docs/specs/SPEC-037-response-channel.md, *Acceptance criteria*, E15): the other machine
// of the network, which says what it reaches of PE and what PE reaches of it. It runs on H1's
// Windows with Node.js alone; it only connects to PE, and changes nothing on H1.
//
//   node e15-peer.mjs --pe <PE's address> --listen <H1's address> --out <file.jsonl>
//     [--port 47815] [--minutes 240]
//
// It ends after --minutes, on Ctrl+C, or when <file.jsonl>.stop exists.
//
// Every 250 ms it opens a TCP connection to PE's --port (probe `tcp`), and each second it sends PE
// an echo request (probe `echo`). It writes a line at its start, one per change of a probe's result
// and one per minute with the count of each result, in the form of PE's own probe
// (../endpoint/e15-isolation.ps1), each with the time the attempt began, in UTC to the millisecond,
// and a change with the milliseconds until the attempt ended:
//
//   {"at":"...Z","from":"h1","kind":"start"}
//   {"at":"...Z","from":"h1","kind":"change","probe":"tcp","result":"ok","was":"timeout","ms":12}
//   {"at":"...Z","from":"h1","kind":"minute","results":{"tcp":{"ok":240},"echo":{"ok":60}}}
//
// A result is `ok`; `refused`, an answer too, since PE's stack sent it; or that nothing came back.
//
// It also listens on --port, for PE alone. A line `echo <text>` is sent back, for the connection
// PE's probe holds open; `wsl <n>`, from the connection a distribution of PE's holds open, is written
// down as {"at":"...Z","from":"h1","kind":"wsl","n":<n>}; `lines` is answered with this clock and every line so far, so that PE's
// script reads them once it has its network back.
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';

// Windows sends its SYN again after a refusal, twice: a refused connection ends after a second or
// more, and a shorter limit would call it silence.
const CONNECT_MS = 2600;
const ECHO_MS = 900;
const LINE_MAX = 200;

// Turns results into lines: one per change of a probe's, one per minute with all the counts.
export class Tally {
  #last = new Map();
  #counts = {};
  #since = null;

  constructor(from) {
    this.from = from;
  }

  add(probe, result, at, ms) {
    const lines = [];
    this.#since ??= at;
    if (at - this.#since >= 60_000) {
      lines.push({ at: new Date(at).toISOString(), from: this.from, kind: 'minute', results: this.#counts });
      this.#counts = {};
      this.#since = at;
    }
    this.#counts[probe] ??= {};
    this.#counts[probe][result] = (this.#counts[probe][result] ?? 0) + 1;
    const was = this.#last.get(probe) ?? null;
    if (was !== result) {
      this.#last.set(probe, result);
      lines.push({ at: new Date(at).toISOString(), from: this.from, kind: 'change', probe, result, was, ms });
    }
    return lines;
  }
}

// Hands on what overlapping attempts give in the order they began.
export class InOrder {
  #begun = 0;
  #next = 0;
  #ended = new Map();

  constructor(take) {
    this.take = take;
  }

  async run(attempt) {
    const turn = this.#begun++;
    const at = Date.now();
    const result = await attempt();
    this.#ended.set(turn, [result, at, Date.now() - at]);
    while (this.#ended.has(this.#next)) {
      const ended = this.#ended.get(this.#next);
      this.#ended.delete(this.#next++);
      this.take(...ended);
    }
  }
}

export function connect(host, port, limit = CONNECT_MS) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const end = (result) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };
    const timer = setTimeout(end, limit, 'timeout');
    socket.once('connect', () => end('ok'));
    socket.on('error', (error) => end({ ECONNREFUSED: 'refused', ETIMEDOUT: 'timeout' }[error.code] ?? `error ${error.code}`));
  });
}

// ping.exe exits 0 on an "unreachable" of this machine's own too: only a reply has a TTL, which
// every language of Windows writes alike.
export function echo(host, limit = ECHO_MS) {
  return new Promise((resolve) => {
    const ping = spawn(path.join(process.env.SystemRoot ?? 'C:/Windows', 'System32', 'ping.exe'), ['-n', '1', '-w', String(limit), host], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
    let said = '';
    ping.stdout.on('data', (data) => { said += data.toString('latin1'); });
    ping.once('error', (error) => resolve(`error ${error.code}`));
    ping.once('close', () => resolve(/TTL=/i.test(said) ? 'ok' : 'timeout'));
  });
}

// The listener: PE's connections alone, a line at a time.
export function listener(pe, lines, write = () => {}) {
  return net.createServer((socket) => {
    socket.on('error', () => socket.destroy());
    if (socket.remoteAddress?.replace(/^::ffff:/, '') !== pe) return void socket.destroy();
    socket.setTimeout(120_000, () => socket.destroy());
    let held = '';
    socket.on('data', (data) => {
      held += data.toString('latin1');
      const asked = held.split('\n');
      held = asked.pop();
      if (held.length > LINE_MAX) return void socket.destroy();
      for (const line of asked) {
        if (line.startsWith('echo ') && line.length <= LINE_MAX) {
          socket.write(`${line.trim()}\n`);
        } else if (/^wsl \d{1,6}$/.test(line)) {
          write({ at: new Date().toISOString(), from: 'h1', kind: 'wsl', n: Number(line.slice(4)) });
        } else if (line.trim() === 'lines') {
          const now = JSON.stringify({ at: new Date().toISOString(), from: 'h1', kind: 'now' });
          return void socket.end(`${[now, ...lines].join('\n')}\n`);
        } else return void socket.destroy();
      }
    });
  });
}

export async function run({ pe, listen, port, minutes, out }) {
  const lines = [];
  const write = (line) => {
    const text = JSON.stringify(line);
    lines.push(text);
    appendFileSync(out, `${text}\n`);
    if (line.kind === 'change') console.log(`${line.at} ${line.probe}: ${line.result}`);
  };
  const server = listener(pe, lines, write);
  await new Promise((resolve, reject) => server.once('error', reject).listen(port, listen, resolve));
  write({ at: new Date().toISOString(), from: 'h1', kind: 'start' });
  const tally = new Tally('h1');
  const probe = (name, attempt, every) => {
    const order = new InOrder((...ended) => tally.add(name, ...ended).forEach(write));
    return setInterval(() => order.run(attempt), every);
  };
  const timers = [probe('tcp', () => connect(pe, port), 250), probe('echo', () => echo(pe), 1000)];
  console.log(`trying ${pe} port ${port}, listening on ${listen}; stop it with Ctrl+C or the file ${out}.stop`);
  await new Promise((resolve) => {
    timers.push(setInterval(() => existsSync(`${out}.stop`) && resolve(), 500));
    timers.push(setTimeout(resolve, minutes * 60_000));
    process.once('SIGINT', resolve);
  });
  timers.forEach(clearInterval);
  await new Promise((resolve) => setTimeout(resolve, CONNECT_MS + 200));
  server.close();
  server.closeAllConnections?.();
}

function options(args) {
  const { values } = parseArgs({
    args,
    options: { pe: { type: 'string' }, listen: { type: 'string' }, out: { type: 'string' }, port: { type: 'string', default: '47815' }, minutes: { type: 'string', default: '240' } },
  });
  const read = { ...values, port: Number(values.port), minutes: Number(values.minutes) };
  if (!net.isIPv4(read.pe ?? '')) throw new Error('--pe is not an IPv4 address');
  if (!net.isIPv4(read.listen ?? '') || read.listen === '0.0.0.0') throw new Error("--listen is not H1's IPv4 address on the lab's network");
  if (!read.out) throw new Error('--out is not given');
  if (!Number.isInteger(read.port) || read.port < 1024 || read.port > 65535) throw new Error('--port is not a port above 1023');
  if (!(read.minutes > 0)) throw new Error('--minutes is not a number of minutes');
  if (existsSync(`${read.out}.stop`)) throw new Error(`${read.out}.stop is there: remove it first`);
  return read;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let read;
  try {
    read = options(process.argv.slice(2));
  } catch (error) {
    console.error(`e15-peer: refused: ${error.message}`);
    process.exit(2);
  }
  await run(read).then(() => process.exit(0), (error) => {
    console.error(`e15-peer: failed: ${error.message}`);
    process.exit(1);
  });
}
