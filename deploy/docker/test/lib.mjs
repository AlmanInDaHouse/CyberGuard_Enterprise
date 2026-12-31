// What the bundle's tests share (SPEC-023 §Acceptance criteria): the bundle's directory, a
// copy of it as an operator unpacks it, its .env, a test CA and the dashboard's pair in
// provided mode, Docker and Compose run for a result, and TOTP codes for the first admin.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { connect as tlsConnect } from "node:tls";
import { gunzipSync } from "node:zlib";

export const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
export const BUNDLE = join(REPO, "deploy", "docker");
export const TAG = process.env.CG_TEST_IMAGE_TAG || "test";

/** The temporary directories a test file made, removed when it exits. */
const made = [];
process.on("exit", () => {
  for (const dir of made) rmSync(dir, { recursive: true, force: true });
});
function tempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  made.push(dir);
  return dir;
}

/** POSIX root: setup.sh gives the TLS key to the proxy's user, which needs it. */
export const IS_ROOT = typeof process.getuid === "function" && process.getuid() === 0;

/** The secrets setup.sh generates (SPEC-023 §Data contracts §3). */
export const SECRETS = [
  "CG_PG_SUPERUSER_PASSWORD",
  "CG_PG_INGEST_OWNER_PASSWORD",
  "CG_PG_INGEST_PASSWORD",
  "CG_PG_API_OWNER_PASSWORD",
  "CG_PG_API_PASSWORD",
  "CG_PG_AI_OWNER_PASSWORD",
  "CG_PG_AI_PASSWORD",
  "CG_CH_ADMIN_PASSWORD",
  "CG_CH_INGEST_PASSWORD",
  "CG_CH_API_PASSWORD",
  "CG_CH_AI_PASSWORD",
  "CG_REDIS_INGEST_PASSWORD",
  "CG_REDIS_API_PASSWORD",
  "CG_INGEST_CA_PASSPHRASE",
  "CG_API_DB_ENC_PASSPHRASE",
  "CG_API_FORENSIC_PASSPHRASE",
  "CG_BACKUP_PASSPHRASE",
];

/** The columns of cges_events that the view the api's queries read does not have (SPEC-021 §Data contracts §7; SPEC-042 §Data contracts §7,
 *  the last three until its part C). */
export const API_EXCLUDED_COLUMNS = [
  "process_command_line",
  "process_user_uid",
  "subject_user_sid",
  "process_cmd_line_redacted",
  "process_cmd_line_possibly_truncated",
  "process_kernel_record_unavailable",
  "platform",
  "logon_service",
  "logon_outcome",
  "logon_target_user",
];

/** What clickhouse-client answered in `r`: its output, or its error's name. */
export function clickhouseAnswer(r) {
  if (r.status === 0) return r.stdout.trim();
  const name = /DB::Exception: [\s\S]*\(([A-Z][A-Z0-9_]*)\)/.exec(r.stderr)?.[1];
  assert.ok(name, r.stderr);
  return name;
}

/**
 * The places in which a setting tells what a process's command line holds, or `column`, to the user
 * whose answers `ask` gives (`clickhouseAnswer`), on the `cges_events` of its database, or `from`.
 * Each of the two
 * settings whose text ClickHouse adds to a query as a condition is sent with one that rows with no
 * line meet and one that none meets: it tells when the two answers differ. It is written in the
 * query, in a subquery, and in one under `= DEFAULT`, which brings back the new analyzer, whose
 * subqueries no profile constrains. explore-ac-010 (services/api) asks with every setting that
 * takes a text, in more places.
 */
export function commandLineTold(ask, { column = "process_command_line", from = "cges_events" } = {}) {
  const settings = {
    additional_table_filters: (condition) => `additional_table_filters = {'cyberguard.cges_events': ${condition}}`,
    parallel_replicas_custom_key: (condition) =>
      `parallel_replicas_custom_key = ${condition}, parallel_replicas_count = 2, parallel_replica_offset = 1, max_parallel_replicas = 2`,
  };
  const count = (setting) => `SELECT count() FROM ${from} SETTINGS ${setting}`;
  const places = {
    "in the query": count,
    "in a subquery": (setting) => `SELECT * FROM (${count(setting)})`,
    "in a subquery, = DEFAULT above": (setting) => `SELECT * FROM (${count(setting)}) SETTINGS allow_experimental_analyzer = DEFAULT`,
  };
  const told = [];
  for (const [name, setting] of Object.entries(settings)) {
    for (const [place, query] of Object.entries(places)) {
      const [held, other] = ["", "x"].map((value) => ask(query(setting(`'${column} = \\'${value}\\''`))));
      if (held !== other) told.push(`${name}, ${place}`);
    }
  }
  return told;
}
/** Every place `commandLineTold` asks in. */
export const COMMAND_LINE_PLACES = ["additional_table_filters", "parallel_replicas_custom_key"].flatMap((name) =>
  ["in the query", "in a subquery", "in a subquery, = DEFAULT above"].map((place) => `${name}, ${place}`));

/** Runs a program; returns its status and output. */
export function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...opts });
  if (r.error) throw r.error;
  return r;
}

/** Runs a program and returns its trimmed standard output, failing on a non-zero exit. */
export function ok(cmd, args, opts = {}) {
  const r = run(cmd, args, opts);
  assert.equal(r.status, 0, `${cmd} ${args.join(" ")}\n${r.stdout}\n${r.stderr}`);
  return r.stdout.trim();
}

/** A pax header's records, `<length> <key>=<value>` each, as { key: value }. */
function paxRecords(body) {
  const out = {};
  for (let at = 0; at < body.length; ) {
    const space = body.indexOf(0x20, at);
    if (space === -1) break;
    const length = Number(body.subarray(at, space).toString("latin1"));
    if (!Number.isInteger(length) || length <= 0) break;
    const record = body.subarray(space + 1, at + length - 1).toString("utf8");
    const eq = record.indexOf("=");
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    at += length;
  }
  return out;
}

/**
 * The entries of a tar archive, compressed with gzip or not: { name, type, size, xattrs, data }.
 * It reads ustar's prefix, pax's extended headers (their paths and SCHILY.xattr records, global
 * ones too) and GNU's long names.
 */
export function tarEntries(archive) {
  const buf = archive[0] === 0x1f && archive[1] === 0x8b ? gunzipSync(archive) : archive;
  const out = [];
  let pax = {};
  let global = {};
  let longName = null;
  for (let at = 0; at + 512 <= buf.length; ) {
    const header = buf.subarray(at, at + 512);
    if (header.every((b) => b === 0)) break;
    const text = (from, length) => {
      const field = header.subarray(from, from + length);
      const end = field.indexOf(0);
      return field.subarray(0, end === -1 ? length : end).toString("utf8");
    };
    const size = header[124] & 0x80 ? Number(header.readBigUInt64BE(128)) : Number.parseInt(text(124, 12).trim() || "0", 8);
    const type = header[156] === 0 ? "0" : String.fromCharCode(header[156]);
    const data = buf.subarray(at + 512, at + 512 + size);
    at += 512 + Math.ceil(size / 512) * 512;
    if (type === "x") {
      pax = paxRecords(data);
      continue;
    }
    if (type === "g") {
      global = { ...global, ...paxRecords(data) };
      continue;
    }
    if (type === "L") {
      const end = data.indexOf(0);
      longName = data.subarray(0, end === -1 ? data.length : end).toString("utf8");
      continue;
    }
    if (type === "K") continue;
    const prefix = text(345, 155);
    const name = pax.path ?? longName ?? (prefix ? `${prefix}/${text(0, 100)}` : text(0, 100));
    const records = { ...global, ...pax };
    const xattrs = Object.fromEntries(
      Object.entries(records)
        .filter(([k]) => k.startsWith("SCHILY.xattr."))
        .map(([k, v]) => [k.slice("SCHILY.xattr.".length), v]),
    );
    out.push({ name: name.replace(/^\.\//, "").replace(/\/$/, ""), type, size, xattrs, data });
    pax = {};
    longName = null;
  }
  return out;
}

/** An image's layers, as `docker save` writes them, in order: each a list of tarEntries. */
export function imageLayers(image) {
  const dir = tempDir("cg-save-");
  const file = join(dir, "image.tar");
  ok("docker", ["save", "-o", file, image]);
  const outer = new Map(tarEntries(readFileSync(file)).map((e) => [e.name, e.data]));
  const manifest = JSON.parse(outer.get("manifest.json").toString("utf8"));
  assert.equal(manifest.length, 1, "docker save wrote more than one image");
  const layers = manifest[0].Layers.map((path) => tarEntries(outer.get(path)));
  rmSync(dir, { recursive: true, force: true });
  return layers;
}

/**
 * A copy of the bundle as an operator has it: without the repository's own parts (test/,
 * proxy/), with the tests' override that names the images built from the commit.
 */
export function copyBundle() {
  const dir = tempDir("cg-bundle-");
  cpSync(BUNDLE, dir, {
    recursive: true,
    filter: (src) => {
      const rel = src.slice(BUNDLE.length).replaceAll("\\", "/");
      return !/^\/(test|proxy)(\/|$)/.test(rel) && !/^\/\.env$/.test(rel);
    },
  });
  return dir;
}

/** .env's variables, the last value of each. */
export function readEnv(dir) {
  const vars = new Map();
  for (const line of readFileSync(join(dir, ".env"), "utf8").split("\n")) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) vars.set(m[1], m[2]);
  }
  return vars;
}

/** Sets variables in .env, in place. */
export function setEnv(dir, values) {
  const file = join(dir, ".env");
  let text = readFileSync(file, "utf8");
  for (const [name, value] of Object.entries(values)) {
    const re = new RegExp(`^${name}=.*$`, "m");
    text = re.test(text) ? text.replace(re, () => `${name}=${value}`) : `${text}${name}=${value}\n`;
  }
  writeFileSync(file, text);
}

/** A free TCP port on the loopback. */
export function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

/**
 * A test CA and, signed by it, the dashboard's certificate for `hostname`, written as the
 * bundle's tls/dashboard.crt and tls/dashboard.key. Returns the CA's PEM.
 */
export function makeDashboardTls(dir, hostname, additionalNames = []) {
  const tls = join(dir, "tls");
  const work = tempDir("cg-tls-");
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  ok("openssl", ["req", "-x509", ...ec, "-keyout", join(work, "ca.key"), "-out", join(work, "ca.crt"),
    "-subj", "/CN=CyberGuard bundle test CA", "-days", "2",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  ok("openssl", ["req", ...ec, "-keyout", join(tls, "dashboard.key"), "-out", join(work, "leaf.csr"),
    "-subj", `/CN=${hostname}`]);
  writeFileSync(join(work, "leaf.ext"), `subjectAltName=${[hostname, ...additionalNames].map((n) => `DNS:${n}`).join(",")}\nextendedKeyUsage=serverAuth\n`);
  ok("openssl", ["x509", "-req", "-in", join(work, "leaf.csr"), "-CA", join(work, "ca.crt"),
    "-CAkey", join(work, "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", join(work, "leaf.ext"),
    "-out", join(tls, "dashboard.crt")]);
  return readFileSync(join(work, "ca.crt"), "utf8");
}

/** A server-side handshake decision, without HTTP. Client certificate verification
 * is deliberately disabled: an unknown SNI must fail at the server, not merely
 * because the client's certificate-name check rejected a completed handshake.
 * A timeout/unreachable listener fails the test rather than counting as refusal. */
export function tlsHandshake(port, servername) {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: "127.0.0.1", port, servername, rejectUnauthorized: false });
    const timer = setTimeout(() => finish(undefined, new Error("TLS probe timed out")), 5000);
    let done = false;
    function finish(accepted, error) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error); else resolve(accepted);
    }
    socket.once("secureConnect", () => finish(true));
    socket.once("error", (error) => {
      if (error.code === "ECONNRESET" || /^ERR_SSL_.*ALERT/.test(error.code ?? "")) finish(false);
      else finish(undefined, error);
    });
  });
}

/** RFC 8785's form of `value`, whose strings are ASCII and whose numbers are integers. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  return `{${Object.keys(value).sort().map((name) => `${JSON.stringify(name)}:${canonical(value[name])}`).join(",")}}`;
}

/** A POST to one of ingest's published listeners, as an agent sends it: its status and body. */
function postIngest(port, path, ca, payload, pair = {}) {
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      { host: "127.0.0.1", port, path, method: "POST", ca, ...pair, agent: false,
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } },
      (res) => {
        let text = "";
        res.setEncoding("utf8").on("data", (d) => {
          text += d;
        });
        res.on("end", () => resolve({ status: res.statusCode, body: text }));
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

/** An agent of the test's own, enrolled with a new token (SPEC-002) as of `platform`: a function that
 *  sends its heartbeat with `events` (SPEC-003, SPEC-017) and gives the answer. `compose` runs a
 *  command of docker compose on the stack and returns its output, and `ports` are ingest's two. */
export async function enrolledAgent(compose, ports, platform = "windows") {
  const exported = compose(["exec", "-T", "ingest", "node", "dist/cli/export-ca.js"]);
  const ca = exported.slice(0, exported.lastIndexOf("\n") + 1);
  const token = compose(["exec", "-T", "ingest", "node", "dist/cli/issue-token.js"]);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const about = { agent_version: "0.1.0", agent_platform: platform, agent_hostname: "BUNDLE-PROBE" };
  const enrolled = await postIngest(ports.enroll, "/v1/agents/enroll", ca, {
    envelope_version: "0.1.0",
    enrollment_token: token,
    agent_pubkey: publicKey.export({ format: "jwk" }).x,
    ...about,
  });
  assert.equal(enrolled.status, 200, enrolled.body);
  const { agent_id, client_certificate } = JSON.parse(enrolled.body);
  const pair = { cert: client_certificate, key: privateKey.export({ type: "pkcs8", format: "pem" }) };
  let sequence = 0;
  return (events) => {
    sequence += 1;
    const sent_at = new Date().toISOString();
    const region = {
      outer_envelope_version: "0.1.0", agent_id, sequence_number: sequence, sent_at,
      nonce: randomBytes(16).toString("base64url"),
      body: {
        envelope_version: "0.1.0", agent: { agent_id, ...about }, sequence_number: sequence, sent_at,
        status: "online", uptime_seconds: 1, events,
      },
    };
    const signature = sign(null, Buffer.from(canonical(region)), privateKey).toString("base64url");
    return postIngest(ports.heartbeat, "/v1/agents/heartbeat", ca, { ...region, signature }, pair);
  };
}

/** RFC 6238 TOTP (SHA-1, 30 s, six digits) of a base32 secret, at `atMs`. */
export function totp(secretBase32, atMs = Date.now()) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secretBase32.replace(/=+$/, "").toUpperCase()) {
    const v = alphabet.indexOf(ch);
    if (v < 0) throw new Error("not base32");
    bits += v.toString(2).padStart(5, "0");
  }
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => Number.parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(atMs / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const n = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(n).padStart(6, "0");
}

/**
 * A code the server accepts now that no earlier sign-in or confirmation used: it accepts one
 * step either side, and refuses a code it saw within 90 s. Waits for the next step when the
 * three are used.
 */
export async function freshCode(secret, used) {
  for (;;) {
    const now = Date.now();
    for (const at of [now, now + 30_000, now - 30_000]) {
      const code = totp(secret, at);
      if (!used.has(code)) {
        used.add(code);
        return code;
      }
    }
    await new Promise((r) => setTimeout(r, 30_000 - (now % 30_000) + 500));
  }
}

/** A password SPEC-008 accepts. */
export function strongPassword() {
  return `Cg-${randomBytes(12).toString("base64url")}-9z`;
}

/** Runs a program with its standard input a pipe the caller writes to. */
export function interactive(cmd, args, opts = {}) {
  const child = spawn(cmd, args, opts);
  const io = { child, stdout: "", stderr: "" };
  child.stdout.setEncoding("utf8").on("data", (d) => {
    io.stdout += d;
  });
  child.stderr.setEncoding("utf8").on("data", (d) => {
    io.stderr += d;
  });
  io.exited = new Promise((resolve) => child.on("exit", (code) => resolve(code)));
  io.write = (line) => child.stdin.write(`${line}\n`);
  io.waitFor = async (re, timeoutMs = 60_000) => {
    const start = Date.now();
    while (!re.test(io.stdout)) {
      if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${re}: ${io.stderr}`);
      await new Promise((r) => setTimeout(r, 100));
    }
    return io.stdout.match(re);
  };
  return io;
}
