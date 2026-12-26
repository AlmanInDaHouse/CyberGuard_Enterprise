// The checks of lab-server-response.sh, on the development host or any machine without the lab
// mark (docs/product/validation-plan.md, P1.7):
//
//   node --test harness/lab/server/lab-server-response.test.mjs
//
// The script itself never runs past its guard here. Its parts do, taken from its text: its Python,
// against a stand-in for create-user.js and a dashboard that holds the sign-in and the orders to
// the rules of dashboard/src/lib/auth/ and services/api/src/auth/; and its VPN's functions, with
// stand-ins for ip, iptables and systemd. Nothing is installed and no network but loopback is used.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHmac, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const slash = (p) => p.split("\\").join("/");
const script = slash(join(here, "lab-server-response.sh"));
const text = readFileSync(script, "utf8");
const lib = slash(join(here, "..", "h3", "lab-lib.sh"));
const serverLib = slash(join(here, "lab-server-lib.sh"));
const MARK = "/etc/cg-lab/lab-host.json";
const AGENT = "0196f0aa-0000-7000-8000-00000000000a";
const EVENT = "0196f0aa-0000-7000-9000-000000000001";

const gitBash = "C:/Program Files/Git/bin/bash.exe";
const bash = process.env.CG_TEST_BASH ?? (process.platform !== "win32" ? "bash" : existsSync(gitBash) ? gitBash : null);
const noBash = bash === null ? "no Git bash on this Windows host (CG_TEST_BASH names one)" : false;
const python = process.platform === "win32" ? "python" : "python3";
const lacks = (command, args) => spawnSync(command, args).status !== 0;
const noPython = lacks(python, ["-I", "-c", "import ssl"]) ? "no python3" : false;
// Git's own openssl on Windows, through its bash.
const bashRun = (args, options = {}) =>
  spawnSync(bash, args, { encoding: "utf8", timeout: 60_000, ...options, env: { ...process.env, MSYS_NO_PATHCONV: "1", ...options.env } });
const noTls = noBash || noPython || (bashRun(["-c", "openssl version"]).status !== 0 ? "no openssl" : false);

const work = slash(mkdtempSync(join(tmpdir(), "cg-lab-response-test-")));
after(() => rmSync(work, { recursive: true, force: true }));

// The script's Python, as its bash gives it to python3.
const source = /^RESPONSE_PY='\n([^']*)'$/m.exec(text)?.[1];
const py = (args, options = {}) => spawnSync(python, ["-I", "-c", source, ...args], { encoding: "utf8", timeout: 60_000, ...options });
// The same without waiting, for the tests whose server runs in this process.
const pyAsync = (args) =>
  new Promise((resolve) => {
    const child = spawn(python, ["-I", "-c", source, ...args]);
    const out = { stdout: "", stderr: "" };
    for (const name of ["stdout", "stderr"]) child[name].on("data", (d) => { out[name] += d; });
    child.on("close", (status) => resolve({ status, ...out }));
  });

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function codeAt(secret, step) {
  let bits = "";
  for (const c of secret) bits += BASE32.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => Number.parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", key).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const SECRET = "GEZDGNBVGY3TQOJQ";
const nowStep = () => Math.floor(Date.now() / 30_000);

// --- the guard and the arguments ---------------------------------------------------------------

const paramsFile = `${work}/lab-params.json`;
writeFileSync(paramsFile, JSON.stringify({ computerName: "cg-lab-test-not-a-machine", evidenceRoot: `${work}/cg-evidence` }));
const span = ["--from", "2026-12-26T10:00:00Z", "--to", "1798282800000"];
const RUNS = [
  ["responder"],
  ["order", "isolate", "--agent-id", AGENT, "--reason", "E15 step 1"],
  ["order", "release", "--agent-id", AGENT, "--reason", "E15 step 3"],
  ["order", "kill", "--agent-id", AGENT, "--event-id", EVENT, "--reason", "E15 step 1"],
  ["orders", "--agent-id", AGENT],
  ["starts", "--agent-id", AGENT, "--image", "cg-e15-kill.exe", ...span],
  ["goodbyes", "--agent-id", AGENT, ...span],
  ["watch", "--agent-id", AGENT, "--minutes", "90"],
  ["capture", "--agent-id", AGENT, ...span],
  ["vpn", "create"],
  ["vpn", "start"],
  ["vpn", "stop"],
  ["vpn", "remove"],
];
for (const args of RUNS) {
  test(`${args.join(" ")} refuses here with the mark's reason and makes nothing`, { skip: noBash }, () => {
    const r = bashRun([script, ...args, "--params", paramsFile, "--dry-run"], { cwd: work });
    assert.equal(r.status, 2, r.stderr);
    assert.equal(r.stdout, "");
    assert.equal(r.stderr.trim().split("\n").length, 1, r.stderr);
    assert.match(r.stderr, /^lab-server-response-[a-z-]+: refused: /);
    if (!existsSync(MARK)) assert.ok(r.stderr.includes(`the lab mark ${MARK} does not exist`), r.stderr);
    assert.equal(existsSync(`${work}/cg-evidence`), false);
  });
}

test("a command that is none of the script's refuses", { skip: noBash }, () => {
  for (const args of [[], ["isolate"], ["order", "stop"], ["vpn"], ["orders", "--agent"]]) {
    const r = bashRun([script, ...args]);
    assert.equal(r.status, 2, args.join(" "));
    assert.match(r.stderr, /refused: /);
  }
});

// --- the stores ----------------------------------------------------------------------------------

test("the stores are read in read-only sessions, and no reading selects a command line or a user", () => {
  assert.match(text, /PGOPTIONS=-c default_transaction_read_only=on -c TimeZone=UTC/);
  assert.match(readFileSync(serverLib, "utf8"), /clickhouse-client --database cyberguard --readonly 1 "\$@"/);
  assert.doesNotMatch(text, /\b(INSERT INTO|DELETE FROM|UPDATE [a-z]|ALTER |TRUNCATE)/);
  // The line is only ever compared with the empty one.
  assert.deepEqual(text.match(/process_command_line.{0,6}/g), ["process_command_line = '' "]);
  assert.doesNotMatch(text, /process_user_uid|subject_user_sid/);
});

test("ingest's log: the agent's lines, each with the address its own request came from", { skip: noPython }, () => {
  const at = Date.parse("2026-12-26T10:00:00.250Z");
  const heard = (reqId, remoteAddress, url = "/v1/agents/heartbeat") => ({ time: at, reqId, req: { method: "POST", url, remoteAddress }, msg: "incoming request" });
  const lines = [
    "not JSON",
    "7",
    heard("req-1", "172.29.48.1"),
    heard("req-1", "127.0.0.1", "/health"),
    { time: at, reqId: "req-1", agent_id: AGENT, sequence_number: 5, response_status: 200, msg: "heartbeat accepted" },
    heard("req-2", "10.99.126.2"),
    { time: at, reqId: "req-2", agent_id: AGENT, reason: "stale_timestamp", response_status: 422, msg: "heartbeat rejected" },
    { time: at, reqId: "req-3", agent_id: randomUUID(), response_status: 200, msg: "heartbeat accepted" },
    { time: at, agent_id: AGENT, silent_since: "a", resumed_at: "b", ended: "reached_again", msg: "agent_silence_resumed" },
  ];
  const r = py(["log", AGENT], { input: lines.map((l) => (typeof l === "string" ? l : JSON.stringify(l))).join("\n") });
  assert.equal(r.status, 0, r.stderr);
  const rows = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(rows, [
    { at: "2026-12-26T10:00:00.250Z", said: "heartbeat accepted", response_status: 200, sequence_number: 5, from: "172.29.48.1" },
    { at: "2026-12-26T10:00:00.250Z", said: "heartbeat rejected", response_status: 422, reason: "stale_timestamp", from: "10.99.126.2" },
    { at: "2026-12-26T10:00:00.250Z", said: "agent_silence_resumed", silent_since: "a", resumed_at: "b", ended: "reached_again", from: null },
  ]);
});

test("the watch writes a line as soon as the row's text changes, whoever stops it afterwards", { skip: noBash }, async () => {
  const watch = /^watch_rows\(\) \{\n[\s\S]*?^\}$/m.exec(text)[0];
  // psql's title and blank lines among the rows, a row that says the same twice, and a goodbye
  // whose next row never comes: the last line must not wait for one.
  const rows = [
    "Sat Dec 26 10:00:00 2026 (every 1s)", "",
    '2026-12-26T10:00:00.000Z|2026-12-26T09:59:59.000Z|{"goodbye" : null, "silent" : false}', "",
    '2026-12-26T10:00:01.000Z|2026-12-26T09:59:59.000Z|{"goodbye" : null, "silent" : false}', "",
    '2026-12-26T10:00:02.000Z|2026-12-26T10:00:01.500Z|{"goodbye" : "shutdown", "note" : "a|b"}',
  ];
  const child = spawn(bash, ["-c", `set -euo pipefail\nagent_id=${AGENT}\npg() { printf '%s\\n' "$ROWS"; exec sleep 30; }\n${watch}\nwatch_rows`], {
    env: { ...process.env, MSYS_NO_PATHCONV: "1", ROWS: rows.join("\n") }, stdio: ["ignore", "pipe", "inherit"],
  });
  try {
    let out = "";
    for await (const data of child.stdout) {
      out += data;
      if (out.includes("shutdown")) break;
    }
    const said = out.trim().split("\n").map((line) => JSON.parse(line));
    assert.deepEqual(said, [
      { at: "2026-12-26T10:00:00.000Z", last_seen: "2026-12-26T09:59:59.000Z", row: { goodbye: null, silent: false } },
      { at: "2026-12-26T10:00:02.000Z", last_seen: "2026-12-26T10:00:01.500Z", row: { goodbye: "shutdown", note: "a|b" } },
    ]);
    assert.equal(child.exitCode, null, "it was still reading");
  } finally {
    child.kill();
  }
});

// --- the user ------------------------------------------------------------------------------------

test("the codes are RFC 6238's", { skip: noPython }, () => {
  const long = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  const upTo = source.slice(0, source.indexOf("\nwhat, args = "));
  const r = spawnSync(python, ["-I", "-c", `${upTo}\nfor t in (59, 1111111109, 20000000000):\n    print(code_at("${long}", t // 30))`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(r.stdout.trim().split(/\r?\n/), ["287082", "081804", "353130"]);
  assert.equal(codeAt(long, 1), "287082", "this file's own");
});

// A stand-in for create-user.js over a pipe: the password, the URI, then a code.
const createUser = `${work}/create-user.mjs`;
writeFileSync(
  createUser,
  `import { createInterface } from "node:readline";
import { writeFileSync } from "node:fs";
const [out, confirms, ...args] = process.argv.slice(2);
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const password = (await lines.next()).value;
process.stdout.write("otpauth://totp/CyberGuard:lab%40cglab.internal?secret=${SECRET}&period=30&digits=6&algorithm=SHA1&issuer=CyberGuard\\n");
const code = (await lines.next()).value;
writeFileSync(out, JSON.stringify({ args, password, code }));
process.stderr.write(confirms === "yes" ? "cg-api: the TOTP factor is confirmed\\n" : "cg-api: that code is not valid (1 of 3)\\n");
`,
);

test("responder: the user's password and secret are in its file alone, once the factor is confirmed", { skip: noPython }, () => {
  const file = `${work}/responder.json`;
  const said = `${work}/said.json`;
  let r = py(["create", file, "lab@cglab.internal", process.execPath, createUser, said, "no", "--role", "analyst"]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /made no user that can sign in/);
  assert.equal(existsSync(file), false, "no file of a user that cannot sign in");
  r = py(["create", file, "lab@cglab.internal", process.execPath, createUser, said, "yes", "--role", "analyst"]);
  assert.equal(r.status, 0, r.stderr);
  const who = JSON.parse(readFileSync(file, "utf8"));
  const given = JSON.parse(readFileSync(said, "utf8"));
  assert.equal(who.secret, SECRET);
  assert.equal(who.password, given.password);
  assert.ok(who.password.length >= 12 && /[a-z]/i.test(who.password) && /[0-9]/.test(who.password), "SPEC-008's policy");
  assert.equal(given.code, codeAt(SECRET, who.last_step));
  assert.ok(Math.abs(who.last_step - nowStep()) <= 1, "the code it gave is written down as used");
  for (const secret of [who.password, SECRET, given.code]) assert.ok(!(r.stdout + r.stderr).includes(secret));
  assert.match(text, /create-user\.js --email "\$1" --role analyst\)/);
});

// --- the orders ----------------------------------------------------------------------------------

const HOST = "cyberguard.cglab.internal";
const USER = { email: "lab@cglab.internal", password: "a1-not-a-real-password" };
// The dashboard: its handlers' checks (isSameOrigin, readCredentials, readBody, the two cookies) and
// the api's code, of this step or of the one on each side, each once.
const seen = { requests: [], used: new Set(), signedIn: null };
let answerOrder;
let server;
let port;
function dashboard(req, res) {
  let body = "";
  req.on("data", (d) => { body += d; });
  req.on("end", () => {
    const send = (status, answer, cookies = []) => {
      res.writeHead(status, { "content-type": "application/json", "set-cookie": cookies });
      res.end(JSON.stringify(answer));
    };
    const parsed = JSON.parse(body);
    seen.requests.push({ url: req.url, body: parsed });
    const origin = new URL(req.headers.origin).host;
    if (origin !== req.headers.host || req.headers["sec-fetch-site"] !== "same-origin") return send(403, { error: "forbidden" });
    if (req.headers["content-type"] !== "application/json") return send(400, { error: "bad_request" });
    const fresh = (code) => {
      const good = [-1, 0, 1].some((d) => codeAt(SECRET, nowStep() + d) === code) && !seen.used.has(code);
      seen.used.add(code);
      return good;
    };
    if (req.url === "/api/auth/login") {
      if (Object.keys(parsed).sort().join() !== "email,password,totp_code") return send(400, { error: "bad_request" });
      if (parsed.email !== USER.email || parsed.password !== USER.password || !fresh(parsed.totp_code)) return send(401, { error: "unauthorized" });
      seen.signedIn = "session-token";
      const end = "HttpOnly; Secure; SameSite=Strict; Path=/";
      return send(200, { ok: true }, [`__Host-cgsess=session-token; ${end}`, `__Host-cgcsrf=csrf-token; ${end}`]);
    }
    if (seen.signedIn === null || req.headers.cookie !== "__Host-cgsess=session-token; __Host-cgcsrf=csrf-token") return send(401, { error: "unauthorized" });
    if (req.url === "/api/auth/logout") {
      seen.signedIn = null;
      return send(200, { ok: true });
    }
    const field = req.url === "/api/response/kill" ? "event_id" : "agent_ids";
    if (Object.keys(parsed).sort().join() !== [field, "reason", "totp_code"].sort().join()) return send(400, { error: "bad_request" });
    if (!fresh(parsed.totp_code)) return send(403, { error: "totp_rejected" });
    return send(...answerOrder(parsed));
  });
}
const ordered = (action, agent_id = AGENT) => ({ command_id: "01a2b22e-61e1-778e-a972-66748fa9388b", agent_id, action, state: "pending" });

before(async () => {
  if (noTls) return;
  const cnf = `${work}/tls.cnf`;
  writeFileSync(
    cnf,
    `[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = x\n[ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = hash\n[leaf]\nsubjectAltName = DNS:${HOST}\nauthorityKeyIdentifier = keyid:always\n`,
  );
  const ec = `-config ${cnf} -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes`;
  const made = bashRun(["-ec", `cd ${work}
openssl req -x509 ${ec} -extensions ca -subj "/CN=test CA" -days 2 -keyout ca.key -out ca.pem
openssl req -new ${ec} -subj "/CN=${HOST}" -keyout leaf.key -out leaf.csr
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ${cnf} -extensions leaf -out leaf.crt`]);
  assert.equal(made.status, 0, made.stderr);
  server = createServer({ key: readFileSync(`${work}/leaf.key`), cert: readFileSync(`${work}/leaf.crt`) }, dashboard);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = server.address().port;
});
after(() => server?.close());

async function give(action, agent, event = "", last_step = 0) {
  Object.assign(seen, { requests: [], used: new Set(), signedIn: null });
  const file = `${work}/who.json`;
  writeFileSync(file, JSON.stringify({ ...USER, secret: SECRET, last_step }));
  const r = await pyAsync(["order", file, HOST, String(port), "127.0.0.1", `${work}/ca.pem`, action, agent, event, "E15 step 1"]);
  for (const secret of [USER.password, SECRET, "session-token", "csrf-token", ...seen.used]) {
    assert.ok(!(r.stdout + r.stderr).includes(secret), "nothing secret is printed");
  }
  return { ...r, who: JSON.parse(readFileSync(file, "utf8")) };
}

test("an isolation is given as the dashboard's page gives it: signed in, one fresh code each, signed out", { skip: noTls }, async () => {
  answerOrder = (body) => [200, { items: [{ agent_id: body.agent_ids[0], order: ordered("isolate"), refused: null }] }];
  const r = await give("isolate", AGENT);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(seen.requests.map((q) => q.url), ["/api/auth/login", "/api/response/isolate", "/api/auth/logout"]);
  assert.deepEqual(seen.requests[1].body.agent_ids, [AGENT]);
  assert.equal(seen.requests[1].body.reason, "E15 step 1");
  assert.equal(seen.used.size, 2, "two codes, not one twice");
  assert.equal(JSON.parse(r.stdout.trim().split("\n").at(-1)).command_id, ordered("isolate").command_id);
  assert.equal(codeAt(SECRET, r.who.last_step), [...seen.used].at(-1), "the last code is written down");
  assert.equal(seen.signedIn, null);
});

test("a kill names its event alone; one of another agent's fails", { skip: noTls }, async () => {
  answerOrder = () => [201, ordered("kill")];
  let r = await give("kill", AGENT, EVENT);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(Object.keys(seen.requests[1].body).sort(), ["event_id", "reason", "totp_code"]);
  assert.equal(seen.requests[1].body.event_id, EVENT);
  answerOrder = () => [201, ordered("kill", randomUUID())];
  r = await give("kill", AGENT, EVENT);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /the event is of another agent/);
});

test("a refused order fails with its reason, and signs out", { skip: noTls }, async () => {
  answerOrder = (body) => [200, { items: [{ agent_id: body.agent_ids[0], order: null, refused: "no_key" }] }];
  let r = await give("release", AGENT);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /the order was refused: no_key/);
  assert.equal(seen.signedIn, null);
  answerOrder = () => [409, { error: "not_a_launch" }];
  r = await give("kill", AGENT, EVENT);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /the order was refused: 409 not_a_launch/);
  assert.equal(seen.signedIn, null);
});

test("a clock that went back stops the order before it sends a code", { skip: noTls }, async () => {
  const r = await give("isolate", AGENT, "", nowStep() + 20);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /the clock of S went back/);
  assert.equal(seen.requests.length, 0);
});

// --- the VPN -------------------------------------------------------------------------------------

// The VPN's functions, between their heading and the script's last case, with the two libraries,
// a folder of this test's and what the body gives in the place of the system's commands.
const vpnText = text.slice(text.indexOf("# --- the VPN ---"), text.lastIndexOf('\ncase "$command" in\n'));
const own = /^own_address\(\) .*$/m.exec(text)[0];
function vpn(name, body) {
  const dir = `${work}/${name}`;
  mkdirSync(dir);
  const file = `${dir}/run.sh`;
  writeFileSync(
    file,
    `set -euo pipefail\nLAB_SCRIPT=test\n. "${lib}"\n. "${serverLib}"\nsecrets="${dir}"\nreadonly vpn_dir="${dir}/vpn"\nweb_name=downloads.cglab.internal\ncalls="${dir}/calls"\n: > "$calls"\n${own}\n${vpnText}\n${body}\n`,
  );
  const r = bashRun([file]);
  return { ...r, dir, calls: readFileSync(`${dir}/calls`, "utf8").trim().split("\n") };
}

test("vpn create: a network no route overlaps, certificates of its own authority, whose key is gone", { skip: noTls }, () => {
  const r = vpn("create", `ip() { printf '%s\\n' "default via 172.29.48.1 dev eth0" "10.99.0.0/16 dev br-1" "172.29.48.0/20 dev eth0"; }\nvpn_create`);
  assert.equal(r.status, 0, r.stderr);
  const at = (f) => `${r.dir}/vpn/${f}`;
  const read = (f) => readFileSync(at(f), "utf8");
  assert.match(read("server.conf"), /^server 10\.231\.126\.0 255\.255\.255\.0$/m, "10.99.126.0/24 is in 10.99.0.0/16");
  for (const f of ["ca.key", "client.key"]) assert.equal(existsSync(at(f)), false, `${f} is left`);
  const bundle = read("pe.ovpn");
  assert.match(bundle, /^remote downloads\.cglab\.internal 1194$/m);
  assert.match(bundle, /^proto tcp4-client$/m);
  assert.match(bundle, /^verify-x509-name cg-lab-vpn-server name$/m);
  const part = (name) => new RegExp(`<${name}>\\n([\\s\\S]*?)</${name}>`).exec(bundle)[1];
  writeFileSync(at("bundle.crt"), part("cert"));
  assert.match(part("key"), /^-----BEGIN PRIVATE KEY-----/);
  assert.equal(part("ca"), read("ca.crt").replace(/\r/g, ""));
  const checks = bashRun(["-ec", `cd "${r.dir}/vpn"
openssl verify -purpose sslserver -CAfile ca.crt server.crt
openssl verify -purpose sslclient -CAfile ca.crt bundle.crt
! openssl verify -purpose sslserver -CAfile ca.crt bundle.crt 2> /dev/null`]);
  assert.equal(checks.status, 0, checks.stderr);
  assert.doesNotMatch(r.stdout + r.stderr, /PRIVATE KEY/, "no key is printed");
});

test("vpn create refuses to overwrite, and leaves nothing when no network is free", { skip: noTls }, () => {
  let r = vpn("exists", `mkdir "$vpn_dir"\nvpn_create`);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /exists \(vpn remove first\)/);
  r = vpn("full", `ip() { printf '%s\\n' 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; }\nvpn_create`);
  assert.equal(r.status, 1);
  assert.equal(existsSync(`${r.dir}/vpn`), false);
});

// Stand-ins that keep one rule and one service, and write each change down.
const SYSTEM = `
rule=0; service=0
ip() { case "$*" in *"route get"*) echo "192.0.2.1 via 172.29.48.1 dev eth0 src 172.29.50.2 uid 0" ;; "link show"*) [ "$service" = 1 ] ;; esac; }
iptables() { case "$2" in
  -C) [ "$rule" = 1 ] ;;
  -I | -D) echo "iptables $*" >> "$calls"; if [ "$2" = -I ]; then rule=1; else rule=0; fi ;;
esac; }
systemctl() { case "$1" in is-active) [ "$service" = 1 ] ;; stop) echo "stop" >> "$calls"; service=0 ;; esac; }
systemd-run() { echo "systemd-run $*" >> "$calls"; service=$starts; }
journalctl() { :; }
modprobe() { echo "modprobe $*" >> "$calls"; }
sleep() { :; }
ss() { [ "$service" = 0 ] || echo "LISTEN 0 32 172.29.50.2:1194 0.0.0.0:*"; }
mkdir "$vpn_dir"; echo "server 10.99.126.0 255.255.255.0" > "$vpn_dir/server.conf"
`;
const rule = "DOCKER-USER -i cgvpn0 -m conntrack --ctstate DNAT --ctdir ORIGINAL -m comment --comment cg-lab-vpn -j RETURN";

test("vpn start admits the tunnel to the published ports; stop and remove take it all back", { skip: noTls }, () => {
  const r = vpn("life", `starts=1\n${SYSTEM}\nvpn_start; vpn_stop; vpn_start; vpn_remove; echo "rule=$rule service=$service"`);
  assert.equal(r.status, 0, r.stderr);
  const calls = r.calls.filter((c) => !c.startsWith("modprobe"));
  const run = /^systemd-run --unit=cg-lab-vpn .* --cd \S+\/vpn --config server\.conf --local 172\.29\.50\.2$/;
  assert.equal(calls[0], `iptables -w -I ${rule}`);
  assert.match(calls[1], run);
  assert.deepEqual(calls.slice(2, 5), ["stop", `iptables -w -D ${rule}`, `iptables -w -I ${rule}`]);
  assert.deepEqual(calls.slice(6), ["stop", `iptables -w -D ${rule}`]);
  assert.match(r.stdout, /S is 10\.99\.126\.1 through it/);
  assert.match(r.stdout, /rule=0 service=0/);
  assert.equal(existsSync(`${r.dir}/vpn`), false);
});

test("a VPN that does not start leaves no rule behind", { skip: noTls }, () => {
  const r = vpn("dead", `starts=0\n${SYSTEM}\nvpn_start`);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does not listen on 172\.29\.50\.2:1194/);
  assert.equal(r.calls.at(-1), `iptables -w -D ${rule}`);
});
