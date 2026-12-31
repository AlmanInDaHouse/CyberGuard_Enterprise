// SPEC-023 deploy_ac_003 and 006 to 012, and SPEC-021 cmdline_ac_012 (its part in the bundle),
// 013 and 020, against the bundle brought up as an operator does:
// setup.sh, `docker compose up --wait`, the first admin through create-user.js, with the
// images built from the commit (docker-compose.test.yml) and provided TLS from a test CA.
// It needs Docker, openssl and POSIX root (setup.sh's chown), and runs when CG_TEST_STACK=1,
// as deploy-ci.yml sets it; deploy_ac_009 and 012 also need a Linux debug build of cg-agent,
// named by CG_TEST_AGENT, and 012 gpg.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { X509Certificate, createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { chmodSync, chownSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, test } from "node:test";
import { connect as tlsConnect } from "node:tls";
import {
  API_EXCLUDED_COLUMNS,
  COMMAND_LINE_PLACES,
  IS_ROOT,
  REPO,
  TAG,
  clickhouseAnswer,
  commandLineTold,
  copyBundle,
  freePort,
  freshCode,
  interactive,
  makeDashboardTls,
  ok,
  readEnv,
  run,
  setEnv,
  strongPassword,
  tlsHandshake,
} from "./lib.mjs";

const ENABLED = process.env.CG_TEST_STACK === "1" && IS_ROOT;
const HOST = "cg.example.test";
const BUDGET_MS = 10 * 60_000;
const AGENT = process.env.CG_TEST_AGENT ?? "";

let dir;
let project;
let env;
let caPem;
let ports;
let elapsedMs;
const admin = { email: "admin@cg.example.test", password: strongPassword(), secret: "" };
const usedCodes = new Set();
const temps = [];
// What deploy_ac_012 finds after a restore: the agent deploy_ac_009 enrolled, the incident
// deploy_ac_010 seeded, the fingerprints both printed and the command key.
const prior = { agentHome: "", agentId: "", caFingerprint: "", commandKey: "", forensicFingerprint: "", incident: "" };

const composeArgs = (args) => ["compose", "-p", project, "-f", "docker-compose.yml", "-f", "docker-compose.test.yml", ...args];
const compose = (args, opts = {}) => run("docker", composeArgs(args), { cwd: dir, ...opts });

/** The services' states, from `docker compose ps -a --format json` (an array or one object a line). */
function states() {
  const out = compose(["ps", "-a", "--format", "json"]).stdout.trim();
  const rows = out.startsWith("[") ? JSON.parse(out) : out.split("\n").filter(Boolean).map((l) => JSON.parse(l));
  return new Map(rows.map((r) => [r.Service, r]));
}

function psql(sql) {
  return ok("docker", composeArgs(["exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "cyberguard", "-Atc", sql]), { cwd: dir });
}

function valkey(user, password, ...command) {
  const r = compose(["exec", "-T", "-e", `VALKEYCLI_AUTH=${password}`, "redis", "valkey-cli", "--user", user, ...command]);
  return `${r.stdout}${r.stderr}`.trim();
}

function clickhouse(user, password, query, ...options) {
  return compose(["exec", "-T", "clickhouse", "clickhouse-client", "--user", user, "--password", password, ...options, "-q", query]);
}

/** What the administrator's `query` answers, trimmed. The query stays out of `query_log`, which
 *  the tests of what ClickHouse keeps read. */
function asAdmin(query) {
  const r = clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), query, "--log_queries", "0");
  assert.equal(r.status, 0, `${query}\n${r.stderr}`);
  return r.stdout.trim();
}

/** The rows `query` answers, as objects. */
const rowsOf = (query) => asAdmin(`${query} FORMAT JSONEachRow`).split("\n").filter(Boolean).map((line) => JSON.parse(line));

/** A request to the proxy's HTTPS port, as a browser reaching CG_DASHBOARD_HOSTNAME sends it. */
function https(method, path, { headers = {}, body, servername = HOST } = {}) {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        host: "127.0.0.1",
        port: ports.https,
        servername,
        ca: caPem,
        method,
        path,
        headers: { Host: `${HOST}:${ports.https}`, ...headers },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (c) => {
          text += c;
        });
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: text }));
      },
    );
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function http(path, headers) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port: ports.http, path, headers }, (res) => {
      res.resume();
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers }));
    });
    req.on("error", reject);
    req.end();
  });
}

const origin = () => `https://${HOST}:${ports.https}`;

/** A sign-in through the proxy; `code` defaults to a fresh TOTP code. */
async function login(extraHeaders = {}, originHeader = origin(), code = undefined) {
  const totp_code = code ?? (await freshCode(admin.secret, usedCodes));
  return https("POST", "/api/auth/login", {
    headers: { Origin: originHeader, "Content-Type": "application/json", ...extraHeaders },
    body: JSON.stringify({ email: admin.email, password: admin.password, totp_code }),
  });
}

/** The cookies a response sets, by name. */
function cookiesOf(res) {
  const out = new Map();
  for (const line of res.headers["set-cookie"] ?? []) {
    const [pair] = line.split(";");
    const eq = pair.indexOf("=");
    out.set(pair.slice(0, eq), pair.slice(eq + 1));
  }
  return out;
}

const nonceOf = (csp) => /'nonce-([^']+)'/.exec(csp ?? "")?.[1];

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

/** An agent of the test's own, enrolled with a new token (SPEC-002): a function that sends its
 *  heartbeat with `events` (SPEC-003, SPEC-017) and gives the answer. */
async function enrolledAgent() {
  const exported = ok("docker", composeArgs(["exec", "-T", "ingest", "node", "dist/cli/export-ca.js"]), { cwd: dir });
  const ca = exported.slice(0, exported.lastIndexOf("\n") + 1);
  const token = ok("docker", composeArgs(["exec", "-T", "ingest", "node", "dist/cli/issue-token.js"]), { cwd: dir });
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const about = { agent_version: "0.1.0", agent_platform: "windows", agent_hostname: "BUNDLE-PROBE" };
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

/** The certificate a TLS listener on a published port presents. */
function peerCertificate(port) {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: "127.0.0.1", port, servername: HOST, rejectUnauthorized: false }, () => {
      const cert = socket.getPeerCertificate();
      socket.destroy();
      resolve(cert);
    });
    socket.on("error", reject);
  });
}

/** A GET to the api from the dashboard's container, on the `app` network, with a session: its
 *  status, media type, for JSON its body, and the first five bytes of any other body. */
function apiGet(path, session) {
  const script = `fetch(new URL(process.argv[1], process.env.API_BASE_URL), { headers: { cookie: "cgsess=" + process.argv[2] } }).then(async (r) => {
    const type = (r.headers.get("content-type") ?? "").split(";")[0];
    const bytes = Buffer.from(await r.arrayBuffer());
    process.stdout.write(JSON.stringify({ status: r.status, type, body: type === "application/json" ? bytes.toString("utf8") : "", head: bytes.subarray(0, 5).toString("latin1") }));
  }, (e) => { process.stderr.write(String(e)); process.exit(1); })`;
  return JSON.parse(ok("docker", composeArgs(["exec", "-T", "dashboard", "node", "-e", script, path, session]), { cwd: dir }));
}

/** The agent started with `toml`: its standard error so far, and a stop that ends it. A
 *  binary that cannot start ends the run as an exit does. */
function startAgent(toml) {
  const child = spawn(AGENT, ["--config", toml], { stdio: ["ignore", "pipe", "pipe"] });
  const out = { stderr: "" };
  child.stderr.on("data", (d) => {
    out.stderr += d;
  });
  const exited = new Promise((resolve) => {
    child.on("exit", resolve);
    child.on("error", (e) => {
      out.stderr += `${e}`;
      resolve(null);
    });
  });
  out.stop = async () => {
    child.kill("SIGINT");
    await exited;
  };
  return out;
}

/** The agent id identity.json holds once the agent has enrolled; empty before, or while it is
 *  being written. */
function enrolledId(home) {
  try {
    return JSON.parse(readFileSync(join(home, "identity.json"), "utf8")).agent_id ?? "";
  } catch {
    return "";
  }
}

/** An agent's configuration, as the marquees write it, with its files under `home`. */
function agentToml(home, enrollUrl, heartbeatUrl, token) {
  return [
    "[server]",
    `url = ${JSON.stringify(enrollUrl)}`,
    `heartbeat_url = ${JSON.stringify(heartbeatUrl)}`,
    `trust_anchor_path = ${JSON.stringify(join(home, "ca.pem"))}`,
    "",
    "[agent]",
    'id = "01934abc-def0-7000-89ab-0000000000cc"',
    'hostname = "BUNDLE-TEST"',
    "",
    "[heartbeat]",
    "interval_seconds = 1",
    "request_timeout_seconds = 5",
    "max_retries = 3",
    "backoff_initial_ms = 100",
    "backoff_factor = 2.0",
    "backoff_max_ms = 1000",
    "",
    "[enrollment]",
    `token = ${JSON.stringify(token)}`,
    `cert_path = ${JSON.stringify(join(home, "cert.pem"))}`,
    `key_path = ${JSON.stringify(join(home, "key.dat"))}`,
    `identity_path = ${JSON.stringify(join(home, "identity.json"))}`,
    "timeout_seconds = 30",
    "max_retries = 3",
    "backoff_initial_ms = 100",
    "backoff_factor = 2.0",
    "",
    "[tls]",
    'minimum_version = "1.3"',
    "",
    "[envelope]",
    'canonical_form = "JCS"',
    "",
  ].join("\n");
}

describe("the bundle's stack", { skip: !ENABLED && "set CG_TEST_STACK=1, as root, with the images built" }, () => {
  before(async () => {
    const start = Date.now();
    dir = copyBundle();
    assert.equal(run("sh", ["setup.sh"], { cwd: dir }).status, 1);
    ports = { https: await freePort(), http: await freePort(), enroll: await freePort(), heartbeat: await freePort() };
    setEnv(dir, {
      CG_DASHBOARD_HOSTNAME: HOST,
      CG_AGENT_SERVER_NAMES: `${HOST},127.0.0.1`,
      CG_BIND_ADDRESS: "127.0.0.1",
      CG_HTTPS_PORT: String(ports.https),
      CG_HTTP_PORT: String(ports.http),
      CG_ENROLL_PORT: String(ports.enroll),
      CG_HEARTBEAT_PORT: String(ports.heartbeat),
    });
    caPem = makeDashboardTls(dir, HOST, ["covered.example.test"]);
    ok("sh", ["setup.sh"], { cwd: dir });
    env = readEnv(dir);
    project = `cgtest${randomBytes(4).toString("hex")}`;

    const up = compose(["up", "-d", "--wait", "--wait-timeout", "600"]);
    if (up.status !== 0) {
      const logs = compose(["logs", "--no-color", "--tail", "60"]);
      assert.fail(`docker compose up --wait: ${up.status}\n${up.stdout}\n${up.stderr}\n${logs.stdout}`);
    }

    // The first admin, as the runbook creates it: the password on standard input, the TOTP
    // factor confirmed at the command.
    const cli = interactive("docker", composeArgs(["exec", "-T", "api", "node", "dist/cli/create-user.js", "--email", admin.email]), { cwd: dir });
    cli.write(admin.password);
    const [uri] = await cli.waitFor(/otpauth:\/\/\S+/);
    admin.secret = new URL(uri).searchParams.get("secret") ?? "";
    cli.write(await freshCode(admin.secret, usedCodes));
    cli.child.stdin.end();
    assert.equal(await cli.exited, 0, `${cli.stdout}\n${cli.stderr}`);
    elapsedMs = Date.now() - start;
    console.log(JSON.stringify({ event: "deploy_ac_003", elapsed_seconds: elapsedMs / 1000, budget_seconds: BUDGET_MS / 1000 }));
  });

  after(() => {
    if (project && dir) compose(["down", "-v", "--remove-orphans"]);
    for (const t of temps) rmSync(t, { recursive: true, force: true });
  });

  test("deploy_ac_003: the seven containers healthy, the migrations applied, the admin written, within 10 minutes", () => {
    const s = states();
    for (const name of ["proxy", "dashboard", "api", "ingest", "postgres", "clickhouse", "redis"]) {
      assert.equal(s.get(name)?.State, "running", name);
      assert.equal(s.get(name)?.Health, "healthy", name);
    }
    for (const name of ["ingest-migrate", "api-migrate", "ai-migrate"]) {
      assert.equal(s.get(name)?.State, "exited", name);
      assert.equal(s.get(name)?.ExitCode, 0, name);
    }
    const [ingestMigrations, apiMigrations, enrolled] = psql(
      `SELECT (SELECT count(*) FROM ingest.kysely_migration), (SELECT count(*) FROM api.api_kysely_migration), (SELECT totp_enrolled FROM api.users WHERE email = '${admin.email}')`,
    ).split("|");
    assert.ok(Number(ingestMigrations) > 0, "ingest's migrations");
    assert.ok(Number(apiMigrations) > 0, "the api's migrations");
    assert.equal(enrolled, "t", "the admin's TOTP factor confirmed");
    assert.ok(elapsedMs < BUDGET_MS, `${elapsedMs} ms`);
  });

  test("deploy_ac_006: each Redis user reaches its own keys and commands alone; default cannot authenticate", () => {
    const ingestPw = env.get("CG_REDIS_INGEST_PASSWORD");
    const apiPw = env.get("CG_REDIS_API_PASSWORD");
    assert.equal(valkey("cg_ingest", ingestPw, "SET", "nonce:x", "1"), "OK");
    assert.match(valkey("cg_ingest", ingestPw, "GET", "cgsess:x"), /NOPERM/);
    assert.match(valkey("cg_ingest", ingestPw, "SET", "cgsess:x", "forged"), /NOPERM/);
    assert.equal(valkey("cg_api", apiPw, "SET", "cgsess:x", "session"), "OK");
    assert.equal(valkey("cg_api", apiPw, "GET", "cgsess:x"), "session");
    assert.match(valkey("cg_api", apiPw, "SET", "nonce:x", "1"), /NOPERM/);
    for (const [user, pw] of [["cg_ingest", ingestPw], ["cg_api", apiPw]]) {
      for (const command of [["KEYS", "*"], ["FLUSHALL"], ["CONFIG", "GET", "maxmemory"], ["CLIENT", "KILL", "ID", "999999"], ["CLIENT", "PAUSE", "1"]]) {
        assert.match(valkey(user, pw, ...command), /NOPERM/, `${user} ${command.join(" ")}`);
      }
    }
    const asDefault = compose(["exec", "-T", "-e", "VALKEYCLI_AUTH=", "redis", "valkey-cli", "--user", "default", "--pass", "anything", "PING"]);
    assert.match(`${asDefault.stdout}${asDefault.stderr}`, /WRONGPASS/);
    assert.doesNotMatch(asDefault.stdout, /PONG/);
  });

  // As SPEC-032 restates it (its §Data contracts §7; SPEC-030 v1det_ac_017): the api reads the
  // three classes it returns, under a ceiling on a query's time that no query may send more than. It reads them
  // in the view of the database cyberguard_api, and nothing of cyberguard (SPEC-021 §Data contracts
  // §7).
  test("deploy_ac_007: the api reads classes 1007, 4001 and 3002 alone, under its time ceiling, and writes nothing; ingest reads every class", () => {
    const ids = { 1007: crypto.randomUUID(), 4001: crypto.randomUUID(), 3002: crypto.randomUUID(), 6003: crypto.randomUUID() };
    const rows = Object.entries(ids)
      .map(([cls, id]) => `(generateUUIDv4(), '${id}', ${cls}, 1, 1, 'u', 'n', now64(9))`)
      .join(", ");
    const ingestPw = env.get("CG_CH_INGEST_PASSWORD");
    const apiPw = env.get("CG_CH_API_PASSWORD");
    const adminPw = env.get("CG_CH_ADMIN_PASSWORD");
    const insert = clickhouse("cg_ingest", ingestPw, `INSERT INTO cyberguard.cges_events (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time) VALUES ${rows}`);
    assert.equal(insert.status, 0, insert.stderr);
    const which = (database) => `SELECT class_uid FROM ${database}.cges_events WHERE toString(event_id) IN ('${Object.values(ids).join("','")}') ORDER BY class_uid`;
    const asApi = clickhouse("cg_api", apiPw, which("cyberguard_api"));
    assert.equal(asApi.status, 0, asApi.stderr);
    assert.equal(asApi.stdout.trim().split("\n").join(","), "1007,3002,4001");
    assert.equal(clickhouseAnswer(clickhouse("cg_api", apiPw, which("cyberguard"))), "ACCESS_DENIED");
    const asIngest = clickhouse("cg_ingest", ingestPw, which("cyberguard"));
    assert.equal(asIngest.stdout.trim().split("\n").join(","), "1007,3002,4001,6003");
    // A start's kernel creation time, to the nanosecond, which the api signs an order with
    // (SPEC-037 §Data contracts §5).
    const start = crypto.randomUUID();
    const started = clickhouse("cg_ingest", ingestPw, `INSERT INTO cyberguard.cges_events (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time, process_kernel_created_time) VALUES (generateUUIDv4(), '${start}', 1007, 1, 1, 'u', 'n', now64(9), fromUnixTimestamp64Nano(1798192800123456789))`);
    assert.equal(started.status, 0, started.stderr);
    const created = clickhouse("cg_api", apiPw, `SELECT toString(toUnixTimestamp64Nano(process_kernel_created_time)) FROM cyberguard_api.cges_events WHERE toString(event_id) = '${start}'`);
    assert.equal(created.status, 0, created.stderr);
    assert.equal(created.stdout.trim(), "1798192800123456789");
    // The profile's ceiling: 300 s by default, and a query that sends more is refused.
    const ceiling = clickhouse("cg_api", apiPw, "SELECT getSetting('max_execution_time')");
    assert.equal(ceiling.status, 0, ceiling.stderr);
    assert.equal(ceiling.stdout.trim(), "300");
    const above = clickhouse("cg_api", apiPw, "SELECT 1 SETTINGS max_execution_time = 301");
    assert.notEqual(above.status, 0, "cg_api ran a query above the ceiling");
    assert.match(above.stderr, /SETTING_CONSTRAINT_VIOLATION/, above.stderr);
    for (const database of ["cyberguard", "cyberguard_api"]) {
      const apiInsert = clickhouse("cg_api", apiPw, `INSERT INTO ${database}.cges_events (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time) VALUES (generateUUIDv4(), generateUUIDv4(), 1007, 1, 1, 'u', 'n', now64(9))`);
      assert.notEqual(apiInsert.status, 0, `cg_api inserted a row into ${database}`);
      assert.match(apiInsert.stderr, /READONLY|ACCESS_DENIED/, apiInsert.stderr);
    }
    const heartbeats = clickhouse("cg_api", apiPw, "SELECT count() FROM cyberguard.heartbeats");
    assert.notEqual(heartbeats.status, 0, "cg_api read heartbeats");
    assert.match(heartbeats.stderr, /ACCESS_DENIED/, heartbeats.stderr);
    // SPEC-017 Amendment 2026-12-08 (the second), item 4: no grant on the events kept apart.
    const quarantine = clickhouse("cg_api", apiPw, "SELECT count() FROM cyberguard.cges_quarantine");
    assert.notEqual(quarantine.status, 0, "cg_api read cges_quarantine");
    assert.match(quarantine.stderr, /ACCESS_DENIED/, quarantine.stderr);
    // The two views alone: not the system log tables, which hold other users' queries, and
    // which the administrator reads. (ClickHouse leaves system.tables, columns and databases
    // to every user, filtered to what that user may see.)
    assert.equal(clickhouse("cg_admin", adminPw, "SYSTEM FLUSH LOGS").status, 0);
    // SPEC-023 Amendment 2026-12-31: each system log table that exists keeps seven days, one that a
    // later image adds too. The flush above has made them all. A column of metric_log's is named after
    // a TTL, so the clause is matched whole.
    const tables = clickhouse("cg_admin", adminPw, "SELECT name, match(create_table_query, ' TTL (event|finish)_date \\\\+ toIntervalDay\\\\(7\\\\)') FROM system.tables WHERE database = 'system' AND engine LIKE '%MergeTree' ORDER BY name");
    assert.equal(tables.status, 0, tables.stderr);
    const kept = tables.stdout.trim().split("\n").map((line) => line.split("\t"));
    assert.ok(kept.some(([name]) => name === "metric_log"), `the tables: ${tables.stdout}`);
    assert.deepEqual(kept.filter(([, seven]) => seven !== "1").map(([name]) => name), [], "tables without seven days");
    for (const table of ["system.query_log", "system.text_log"]) {
      assert.equal(clickhouse("cg_admin", adminPw, `EXISTS TABLE ${table}`).stdout.trim(), "1", table);
      const r = clickhouse("cg_api", apiPw, `SELECT count() FROM ${table}`);
      assert.notEqual(r.status, 0, `cg_api read ${table}`);
      assert.match(r.stderr, /ACCESS_DENIED/, `${table}: ${r.stderr}`);
    }
  });

  // SPEC-039 §Data contracts §3, and ADR-0015's Amendment 2026-12-26.
  test("triage_ac_004: a new installation has the AI's accounts as the upgrade's step leaves them; cg_ai reads the three classes in its view, and nothing else", () => {
    const upgrade = readFileSync(join(REPO, "docs/operations/upgrade.md"), "utf8").replaceAll("\r", "");
    const check = /<!-- upgrade: ai-check -->\n\n```sh\n([\s\S]*?)```/.exec(upgrade)?.[1];
    assert.ok(check, "the documented check");
    const made = ok("sh", ["-eu", "-c", check], { cwd: dir,
      env: { ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml" } });
    assert.ok(upgrade.includes(`\n${made}\n`), made);

    const ids = { 1007: crypto.randomUUID(), 4001: crypto.randomUUID(), 3002: crypto.randomUUID(), 6003: crypto.randomUUID() };
    const rows = Object.entries(ids).map(([cls, id]) => `(generateUUIDv4(), '${id}', ${cls}, 1, 1, 'u', 'n', now64(9))`).join(", ");
    const insert = clickhouse("cg_ingest", env.get("CG_CH_INGEST_PASSWORD"), `INSERT INTO cyberguard.cges_events (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time) VALUES ${rows}`);
    assert.equal(insert.status, 0, insert.stderr);
    const asAi = (query) => clickhouseAnswer(clickhouse("cg_ai", env.get("CG_CH_AI_PASSWORD"), query));
    const which = (database) => `SELECT class_uid FROM ${database}.cges_events WHERE toString(event_id) IN ('${Object.values(ids).join("','")}') ORDER BY class_uid`;
    assert.equal(asAi(which("cyberguard_ai")).split("\n").join(","), "1007,3002,4001");
    assert.equal(asAi("SELECT count(process_command_line) > 0 FROM cyberguard_ai.cges_events"), "1");
    assert.equal(asAi("SELECT getSetting('max_execution_time')"), "60");
    assert.equal(asAi("SELECT 1 SETTINGS max_execution_time = 61"), "SETTING_CONSTRAINT_VIOLATION");
    for (const table of ["cyberguard.cges_events", "cyberguard_api.cges_events", "cyberguard.heartbeats", "cyberguard.cges_quarantine", "system.query_log"]) {
      assert.equal(asAi(`SELECT count() FROM ${table}`), "ACCESS_DENIED", table);
    }
    for (const database of ["cyberguard", "cyberguard_ai"]) {
      assert.match(asAi(`INSERT INTO ${database}.cges_events (agent_id, event_id, class_uid) VALUES (generateUUIDv4(), generateUUIDv4(), 1007)`), /^(READONLY|ACCESS_DENIED)$/, database);
    }
    assert.equal(clickhouseAnswer(clickhouse("cg_ai_view", "", "SELECT 1")), "AUTHENTICATION_FAILED");
  });

  describe("deploy_ac_008: the edge and a sign-in", () => {
    test("TLS refuses absent/uncovered SNI in both modes, with an additional covered provided name (#134)", async () => {
      try {
        for (const mode of ["provided", "internal"]) {
          setEnv(dir, { CG_TLS_MODE: mode });
          const up = compose(["up", "-d", "--wait", "--no-deps", "proxy"]);
          assert.equal(up.status, 0, up.stderr);
          assert.equal(await tlsHandshake(ports.https, HOST), true);
          assert.equal(await tlsHandshake(ports.https, ""), false);
          assert.equal(await tlsHandshake(ports.https, "uncovered.example.test"), false);
          if (mode === "provided") {
            assert.equal(await tlsHandshake(ports.https, "covered.example.test"), true);
            const other = await https("GET", "/login", { servername: "covered.example.test", headers: { Host: "covered.example.test" } });
            assert.equal(other.status, 421);
            assert.equal(other.body, "");
            assert.equal(other.headers["strict-transport-security"], undefined);
            assert.equal(other.headers["content-security-policy"], undefined);
          }
          assert.equal(await tlsHandshake(ports.https, HOST), true);
        }
      } finally {
        setEnv(dir, { CG_TLS_MODE: "provided" });
        const restored = compose(["up", "-d", "--wait", "--no-deps", "proxy"]);
        assert.equal(restored.status, 0, restored.stderr);
      }
    });

    test("HTTPS answers with HSTS and the dashboard's headers; HTTP redirects to HTTPS on the published port", async () => {
      const first = await https("GET", "/login");
      const second = await https("GET", "/login");
      assert.equal(first.status, 200);
      assert.equal(first.headers["strict-transport-security"], "max-age=31536000");
      const nonce = nonceOf(first.headers["content-security-policy"]);
      assert.ok(nonce);
      assert.notEqual(nonceOf(second.headers["content-security-policy"]), nonce);
      assert.equal(
        first.headers["content-security-policy"],
        `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`,
      );
      assert.equal(first.headers["x-content-type-options"], "nosniff");
      assert.equal(first.headers["referrer-policy"], "same-origin");
      assert.equal(first.headers["permissions-policy"], "camera=(), microphone=(), geolocation=()");
      const scripts = [...first.body.matchAll(/<script\b[^>]*>/g)].map((m) => m[0]);
      assert.ok(scripts.length > 0);
      for (const tag of scripts) assert.ok(tag.includes(`nonce="${nonce}"`), tag);

      const redirect = await http("/incidents?x=1", { Host: HOST });
      assert.equal(redirect.status, 308);
      assert.equal(redirect.headers.location, `https://${HOST}:${ports.https}/incidents?x=1`);
    });

    test("another host is answered 421, proxied nowhere; the dashboard's hostname in another letter case is proxied (the second Amendment 2026-10-26, item 5)", async () => {
      const other = await https("GET", "/login", { headers: { Host: `other.example.test:${ports.https}` } });
      assert.equal(other.status, 421);
      assert.equal(other.body, "");
      assert.equal(other.headers["strict-transport-security"], undefined);
      // The dashboard sets its CSP on every response: none means the dashboard was not reached.
      assert.equal(other.headers["content-security-policy"], undefined);
      const upper = await https("GET", "/login", { headers: { Host: `${HOST.toUpperCase()}:${ports.https}` } });
      assert.equal(upper.status, 200);
      assert.equal(upper.headers["strict-transport-security"], "max-age=31536000");
    });

    test("only the proxy's and ingest's ports are published on a host address", () => {
      const s = states();
      for (const name of ["api", "dashboard", "postgres", "clickhouse", "redis"]) {
        const published = (s.get(name)?.Publishers ?? []).filter((p) => p.PublishedPort);
        assert.deepEqual(published, [], name);
      }
    });

    test("the admin signs in: 200, the __Host- cookies, and the incidents page answers with them", async () => {
      const res = await login();
      assert.equal(res.status, 200, res.body);
      const cookies = cookiesOf(res);
      assert.ok(cookies.get("__Host-cgsess"));
      assert.ok(cookies.get("__Host-cgcsrf"));
      const incidents = await https("GET", "/incidents", {
        headers: { Cookie: `__Host-cgsess=${cookies.get("__Host-cgsess")}; __Host-cgcsrf=${cookies.get("__Host-cgcsrf")}` },
      });
      assert.equal(incidents.status, 200);
    });

    test("a sign-in carrying X-Forwarded-For is recorded with the address the proxy saw, not the header's", async () => {
      const res = await login({ "X-Forwarded-For": "203.0.113.9" });
      assert.equal(res.status, 200, res.body);
      const recorded = psql("SELECT host(source_ip) FROM api.audit_log WHERE action = 'auth.login.ok' ORDER BY id DESC LIMIT 1");
      assert.notEqual(recorded, "203.0.113.9");
      // The proxy's access log names the client it saw for each sign-in.
      const seen = compose(["logs", "--no-color", "--no-log-prefix", "proxy"])
        .stdout.split("\n")
        .filter((l) => l.includes('"uri":"/api/auth/login"'))
        .map((l) => JSON.parse(l.slice(l.indexOf("{"))).request.remote_ip);
      assert.ok(seen.includes(recorded), `${recorded} not among ${seen.join(", ")}`);
    });

    test("a sign-in from another origin is refused, the proxy having set X-Forwarded-Host to the request's Host", async () => {
      // Refused before the code is read: any code does.
      const res = await login({ "X-Forwarded-Host": "evil.example" }, "https://evil.example", "000000");
      assert.equal(res.status, 403);
    });
  });

  describe("deploy_ac_009: an agent enrolls and reports", { skip: !AGENT && "set CG_TEST_AGENT to a Linux debug build of cg-agent" }, () => {
    let caPemIngest;
    let token;

    test("export-ca.js prints the CA and the SHA-256 of its DER; issue-token.js prints a token", () => {
      const out = ok("docker", composeArgs(["exec", "-T", "ingest", "node", "dist/cli/export-ca.js"]), { cwd: dir });
      const m = /^(-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----)\nsha256:([0-9a-f]{64})$/.exec(out);
      assert.ok(m, out);
      caPemIngest = `${m[1]}\n`;
      prior.caFingerprint = `sha256:${m[2]}`;
      assert.equal(m[2], createHash("sha256").update(new X509Certificate(caPemIngest).raw).digest("hex"));
      token = ok("docker", composeArgs(["exec", "-T", "ingest", "node", "dist/cli/issue-token.js"]), { cwd: dir });
      assert.match(token, /^\S{16,}$/);
    });

    test("the certificate both listeners present names each entry of CG_AGENT_SERVER_NAMES", async () => {
      const certs = [];
      for (const port of [ports.enroll, ports.heartbeat]) {
        const cert = await peerCertificate(port);
        assert.deepEqual(cert.subjectaltname.split(", ").sort(), ["DNS:cg.example.test", "IP Address:127.0.0.1"], `port ${port}`);
        certs.push(cert.fingerprint256);
      }
      assert.equal(certs[0], certs[1], "the two listeners present one certificate");
    });

    test("the agent, trusting the exported CA, enrolls and has a heartbeat row within 60 seconds", async () => {
      assert.ok(caPemIngest && token, "export-ca.js and issue-token.js ran");
      const home = mkdtempSync(join(tmpdir(), "cg-agent-"));
      temps.push(home);
      writeFileSync(join(home, "ca.pem"), caPemIngest);
      // A name of CG_AGENT_SERVER_NAMES (its address) and the published ports.
      writeFileSync(join(home, "agent.toml"), agentToml(home, `https://127.0.0.1:${ports.enroll}`, `https://127.0.0.1:${ports.heartbeat}`, token));
      const start = Date.now();
      const agent = startAgent(join(home, "agent.toml"));
      try {
        let agentId = "";
        let rows = 0;
        let seenAt = 0;
        while (rows === 0 && Date.now() - start < 60_000) {
          await new Promise((r) => setTimeout(r, 1000));
          agentId ||= enrolledId(home);
          if (agentId) {
            const r = clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), `SELECT count() FROM cyberguard.heartbeats WHERE agent_id = toUUID('${agentId}')`);
            rows = Number(r.stdout.trim() || 0);
            seenAt = Date.now();
          }
        }
        assert.ok(agentId, `the agent did not enroll: ${agent.stderr}`);
        prior.agentHome = home;
        prior.agentId = agentId;
        assert.ok(rows > 0, `no heartbeat row for ${agentId}: ${agent.stderr}`);
        // The row was there when the query began, at most 60 s in.
        const seconds = (seenAt - start) / 1000;
        assert.ok(seconds <= 60, `the heartbeat row came after ${seconds} s`);
        console.log(JSON.stringify({ event: "deploy_ac_009", agent_id: agentId, seconds_to_heartbeat_row: seconds }));
      } finally {
        await agent.stop();
      }
    });
  });

  // SPEC-037 §Data contracts §6: the api made it at its first start, as cg_api.
  test("command-key.js prints the key the command_key row holds and its id, the SHA-256 of its 32 bytes", () => {
    const printed = ok("docker", composeArgs(["exec", "-T", "api", "node", "dist/cli/command-key.js"]), { cwd: dir });
    const [key, id] = printed.split("\n");
    assert.match(key, /^[A-Za-z0-9_-]{43}$/, "the key in base64url, unpadded");
    const raw = Buffer.from(key, "base64url");
    assert.equal(raw.toString("hex"), psql("SELECT encode(public_key, 'hex') FROM api.command_key"));
    assert.equal(id, `sha256:${createHash("sha256").update(raw).digest("hex")}`);
    prior.commandKey = printed;
  });

  describe("deploy_ac_010: the forensic anchor", () => {
    let fingerprint;
    let exportPath;

    test("forensic-key.js prints the key the forensic_key row holds and the SHA-256 of its 32 bytes", () => {
      const [key, fp] = ok("docker", composeArgs(["exec", "-T", "api", "node", "dist/cli/forensic-key.js"]), { cwd: dir }).split("\n");
      const stored = psql("SELECT encode(public_key, 'hex') FROM api.forensic_key WHERE id = 1");
      assert.match(key, /^[A-Za-z0-9_-]{43}$/, "the key in base64url, unpadded");
      const raw = Buffer.from(key, "base64url");
      assert.equal(raw.length, 32);
      assert.equal(raw.toString("hex"), stored);
      assert.equal(fp, `sha256:${createHash("sha256").update(raw).digest("hex")}`);
      fingerprint = fp;
      prior.forensicFingerprint = fp;
    });

    test("an export of a seeded incident, requested from the api on the app network with an admin's session, carries the fingerprint; the report answers", async () => {
      assert.ok(fingerprint, "forensic-key.js ran");
      const ids = { agent: randomUUID(), event: randomUUID(), alert: randomUUID(), incident: randomUUID() };
      psql(`INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at) VALUES ('${ids.agent}', 'default', '\\x00', 'seeded', now() + interval '1 day')`);
      psql(
        `INSERT INTO ingest.alerts (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id, source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time, status)
         VALUES ('${ids.alert}', 'default', '${ids.agent}', 'Office spawned a script host', 4, 'rule', 'rule.office_spawns_script_host', ARRAY['${ids.event}']::uuid[], 0.9, 0.9, '{"tactics":["execution"],"techniques":["T1059.001"]}', '${ids.agent}::rule::${ids.alert}', now(), 'new')`,
      );
      psql(
        `INSERT INTO ingest.incidents (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids, grouping_key, window_start)
         VALUES ('${ids.incident}', 'default', '${ids.agent}', 'open', 'Execution activity', 4, '{"tactics":["execution"],"techniques":["T1059.001"]}', ARRAY['${ids.alert}']::uuid[], 'default::${ids.agent}::${ids.incident}', now())`,
      );
      const insert = clickhouse(
        "cg_ingest",
        env.get("CG_CH_INGEST_PASSWORD"),
        `INSERT INTO cyberguard.cges_events (org_id, agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time) VALUES ('default', '${ids.agent}', '${ids.event}', 1007, 1, 4242, 'u', 'powershell.exe', now64(9))`,
      );
      assert.equal(insert.status, 0, insert.stderr);

      const signedIn = await login();
      assert.equal(signedIn.status, 200, signedIn.body);
      const session = cookiesOf(signedIn).get("__Host-cgsess");
      const doc = apiGet(`/v1/incidents/${ids.incident}/forensic-export`, session);
      assert.equal(doc.status, 200, doc.body);
      const exported = JSON.parse(doc.body);
      assert.equal(exported.forensic_pubkey_sha256, fingerprint);
      assert.equal(exported.events.length, 1);
      const report = apiGet(`/v1/incidents/${ids.incident}/report`, session);
      assert.equal(report.status, 200);
      assert.equal(report.type, "application/pdf");
      assert.equal(report.head, "%PDF-");

      const forensicDoc = readFileSync(join(REPO, "docs/operations/forensic-verification.md"), "utf8");
      const auditCommand = /<!-- forensic: audit -->\r?\n\r?\n```sh\r?\n([\s\S]*?)```/.exec(forensicDoc)?.[1];
      assert.ok(auditCommand, "documented owner-role audit query");
      assert.ok(ok("sh", ["-c", auditCommand.replaceAll("\r", "")], { cwd: dir,
        env: { ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml" },
      }).includes(ids.incident),
        "the documented query reads this export's audit row");

      prior.incident = ids.incident;
      const io = mkdtempSync(join(tmpdir(), "cg-export-"));
      temps.push(io);
      // Read by the api image's uid 1000.
      chmodSync(io, 0o755);
      exportPath = join(io, "export.json");
      writeFileSync(exportPath, doc.body);
    });

    test("verify-export.js, from the api's image with no store reachable: verified with the fingerprint, refused without, failed for another key, a changed event or a changed signature", () => {
      assert.ok(exportPath, "an export was written");
      const io = dirname(exportPath);
      const verify = (file, ...args) =>
        run("docker", ["run", "--rm", "--network", "none", "-v", `${io}:/in:ro`, `cyberguard-api:${TAG}`, "node", "dist/cli/verify-export.js", ...args, `/in/${file}`]);
      const original = JSON.parse(readFileSync(exportPath, "utf8"));

      const good = verify("export.json", "--fingerprint", fingerprint);
      assert.equal(good.status, 0, good.stderr);
      assert.equal(good.stdout.trim(), `verified: 1 events, chain head ${original.chain_root}`);

      assert.equal(verify("export.json").status, 2);

      const other = verify("export.json", "--fingerprint", `sha256:${"0".repeat(64)}`);
      assert.equal(other.status, 1);
      assert.match(`${other.stdout}${other.stderr}`, /the export's key does not match the recorded fingerprint/);

      const changedEvent = structuredClone(original);
      changedEvent.events[0].process_name = "cmd.exe";
      writeFileSync(join(io, "event.json"), JSON.stringify(changedEvent));
      const event = verify("event.json", "--fingerprint", fingerprint);
      assert.equal(event.status, 1);
      assert.match(`${event.stdout}${event.stderr}`, /the events do not give the export's chain head/);

      const changedSignature = structuredClone(original);
      const sig = Buffer.from(changedSignature.root_signature, "base64url");
      sig[0] ^= 0xff;
      changedSignature.root_signature = sig.toString("base64url");
      writeFileSync(join(io, "signature.json"), JSON.stringify(changedSignature));
      const signature = verify("signature.json", "--fingerprint", fingerprint);
      assert.equal(signature.status, 1);
      assert.match(`${signature.stdout}${signature.stderr}`, /the signature does not verify/);
    });

    test("the auditor's private export verifies under its own non-root uid, without network or write access", () => {
      const io = mkdtempSync(join(tmpdir(), "cg-private-export-"));
      temps.push(io);
      writeFileSync(join(io, "export.json"), readFileSync(exportPath), { mode: 0o600 });
      chmodSync(io, 0o700);
      chownSync(join(io, "export.json"), 1001, 1001);
      chownSync(io, 1001, 1001);
      const verify = (uid) => run("docker", ["run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--user", `${uid}:${uid}`, "-v", `${io}:/in:ro`,
        `cyberguard-api:${TAG}`, "node", "dist/cli/verify-export.js", "--fingerprint", fingerprint, "/in/export.json"]);
      const good = verify(1001);
      assert.equal(good.status, 0, good.stderr);
      assert.match(good.stdout, /^verified: 1 events,/);
      const refused = verify(1002);
      assert.equal(refused.status, 2);
      assert.match(refused.stderr, /cannot read/);
    });
  });

  describe("cmdline_ac_013: the api's ClickHouse user reads a view of the columns the api's queries name, and nothing else", () => {
    test("a new installation has what the upgrade's step leaves, as its check prints it", () => {
      const upgrade = readFileSync(join(REPO, "docs/operations/upgrade.md"), "utf8").replaceAll("\r", "");
      const check = /<!-- upgrade: clickhouse-api-columns-check -->\n\n```sh\n([\s\S]*?)```/.exec(upgrade)?.[1];
      assert.ok(check, "the documented check");
      const rights = ok("sh", ["-eu", "-c", check], { cwd: dir,
        env: { ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml" } });
      // The right to the second view is the next step's (cmdview_ac_009), as the document says there.
      const second = "GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api";
      assert.ok(upgrade.includes(`a second line follows \`cg_api\`'s right, \`${second}\`.`));
      const lines = rights.split("\n");
      assert.equal(lines.filter((line) => line === second).length, 1, rights);
      assert.ok(upgrade.includes(`\n${lines.filter((line) => line !== second).join("\n")}\n`), rights);
    });

    test("nobody signs in as the view's user", () => {
      assert.equal(clickhouseAnswer(clickhouse("cg_api_view", "", "SELECT 1")), "AUTHENTICATION_FAILED");
    });

    test("as cg_api, a SELECT of each excluded column fails, in the answer or in a filter: the view has none, and the table is refused", () => {
      const asApi = (query) => clickhouseAnswer(clickhouse("cg_api", env.get("CG_CH_API_PASSWORD"), query));
      for (const column of API_EXCLUDED_COLUMNS) {
        for (const [table, error] of [["cyberguard_api.cges_events", "UNKNOWN_IDENTIFIER"], ["cyberguard.cges_events", "ACCESS_DENIED"]]) {
          for (const query of [`SELECT ${column} FROM ${table}`, `SELECT event_id FROM ${table} FINAL WHERE toString(${column}) != ''`]) {
            assert.equal(asApi(query), error, query);
          }
        }
      }
    });

    // The administrator, who reads the table, is told by the same questions.
    test("as cg_api, no setting tells what such a column holds, in the query or in a subquery", () => {
      const asked = (user, password, database) => (query) => clickhouseAnswer(clickhouse(user, env.get(password), query, "--database", database, "--log_queries", "0"));
      assert.deepEqual(commandLineTold(asked("cg_admin", "CG_CH_ADMIN_PASSWORD", "cyberguard")), COMMAND_LINE_PLACES);
      assert.deepEqual(commandLineTold(asked("cg_api", "CG_CH_API_PASSWORD", "cyberguard_api")), []);
    });

    // The export and the report read as the drill does, and ran through the same view above. Each
    // event is stored twice, as a delivery repeated stores it, and no merge joins the copies.
    test("every query of the api succeeds as cg_api, and gives an event delivered twice once: the drill's, an alert's logon name, the explorer's and a kill's", async (t) => {
      asAdmin("SYSTEM STOP MERGES cyberguard.cges_events");
      t.after(() => asAdmin("SYSTEM START MERGES cyberguard.cges_events"));
      const agent = randomUUID();
      const ids = { parent: randomUUID(), child: randomUUID(), connection: randomUUID(), logon: randomUUID(), alert: randomUUID(), incident: randomUUID() };
      asAdmin(`INSERT INTO cyberguard.cges_events
        (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, image_file_name, process_parent_pid, process_kernel_created_time,
         src_ip, dst_ip, dst_port, user_uid, user_name, user_domain, logon_type_id, time) VALUES
        ('${agent}', '${ids.parent}', 1007, 1, 700, 'uid-parent', 'parent.exe', 'C:\\\\Probe\\\\parent.exe', NULL, fromUnixTimestamp64Nano(1798192800123456789), '', '', 0, '', '', '', 0, now64(9) - INTERVAL 40 SECOND),
        ('${agent}', '${ids.child}', 1007, 1, 701, 'uid-child', 'child.exe', 'C:\\\\Probe\\\\child.exe', 700, NULL, '', '', 0, '', '', '', 0, now64(9) - INTERVAL 30 SECOND),
        ('${agent}', '${ids.connection}', 4001, 1, 700, 'uid-parent', '', '', NULL, NULL, '192.0.2.10', '198.51.100.7', 443, '', '', '', 0, now64(9) - INTERVAL 20 SECOND),
        ('${agent}', '${ids.logon}', 3002, 1, 0, '', '', '', NULL, NULL, '192.0.2.11', '', 0, 'S-1-5-21-9-9-9-1002', 'p.robe', 'LAB', 3, now64(9) - INTERVAL 10 SECOND)`);
      asAdmin(`INSERT INTO cyberguard.cges_events SELECT * REPLACE (arrived_at + INTERVAL 1 SECOND AS arrived_at) FROM cyberguard.cges_events WHERE agent_id = '${agent}'`);
      assert.equal(asAdmin(`SELECT count() FROM cyberguard.cges_events WHERE agent_id = '${agent}'`), "8");
      psql(`INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at) VALUES ('${agent}', 'default', '\\x00', 'seeded', now() + interval '1 day')`);
      psql(
        `INSERT INTO ingest.detection_rules (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
         VALUES ('rule.cmdline_ac_013', 'A probe', 'high', 'authentication', 4, 3002, '{"tactics":["execution"],"techniques":["T1059.001"]}', true)`,
      );
      psql(
        `INSERT INTO ingest.alerts (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id, source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time, status)
         VALUES ('${ids.alert}', 'default', '${agent}', 'A probe', 4, 'rule', 'rule.cmdline_ac_013', ARRAY['${ids.logon}', '${ids.connection}', '${ids.child}']::uuid[], 0.9, 0.9, '{"tactics":["execution"],"techniques":["T1059.001"]}', '${agent}::rule::${ids.alert}', now(), 'new')`,
      );
      psql(
        `INSERT INTO ingest.incidents (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids, grouping_key, window_start)
         VALUES ('${ids.incident}', 'default', '${agent}', 'open', 'A probe', 4, '{"tactics":["execution"],"techniques":["T1059.001"]}', ARRAY['${ids.alert}']::uuid[], 'default::${agent}::${ids.incident}', now())`,
      );

      const signedIn = await login();
      assert.equal(signedIn.status, 200, signedIn.body);
      const session = cookiesOf(signedIn).get("__Host-cgsess");
      const read = (path) => {
        const r = apiGet(path, session);
        assert.equal(r.status, 200, `${path}: ${r.body}`);
        return JSON.parse(r.body);
      };
      const drill = read(`/v1/incidents/${ids.incident}/events`);
      assert.deepEqual(drill.events.map((e) => e.event_id), [ids.child, ids.connection, ids.logon]);
      assert.equal(read(`/v1/alerts/${ids.alert}`).user_name, "p.robe");

      const range = { from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date(Date.now() + 60_000).toISOString(), agent_id: agent };
      const explore = (path, filter) => read(`${path}?${new URLSearchParams({ ...range, ...filter })}`);
      const search = (filter) => explore("/v1/events", filter).items.map((e) => e.event_id);
      for (const [filter, found] of [
        [{}, [ids.logon, ids.connection, ids.child, ids.parent]],
        [{ class_uid: "1007" }, [ids.child, ids.parent]],
        [{ image: "child.exe" }, [ids.child]],
        [{ parent_image: "parent.exe" }, [ids.child]],
        [{ ip: "192.0.2.0/24" }, [ids.logon, ids.connection]],
        [{ port: "443" }, [ids.connection]],
        [{ process_uid: "uid-parent" }, [ids.connection, ids.parent]],
        [{ logon_type_id: "3" }, [ids.logon]],
        [{ user_uid: "s-1-5-21-9-9-9-1002" }, [ids.logon]],
        [{ user_name: "P.ROBE" }, [ids.logon]],
        [{ user_domain: "lab" }, [ids.logon]],
      ]) {
        assert.deepEqual(search(filter), found, JSON.stringify(filter));
      }
      const page = explore("/v1/events/timeline", { limit: "2" });
      assert.deepEqual(page.items.map((e) => e.event_id), [ids.parent, ids.child]);
      const next = explore("/v1/events/timeline", { limit: "2", cursor: page.next_cursor });
      assert.deepEqual(next.items.map((e) => e.event_id), [ids.connection, ids.logon]);

      // The kill's own read, by the api's code in its container: the route also asks for a code of
      // the admin's and for an agent that takes orders.
      const launch = `import { pino } from "pino";
        import { createClickHouseReader } from "./dist/services.js";
        import { readLaunch } from "./dist/response/launch.js";
        const ch = createClickHouseReader(process.env, pino({ level: "silent" }));
        const found = await readLaunch(ch, "default", process.argv[1]);
        await ch.close();
        process.stdout.write(JSON.stringify(found));`;
      const found = JSON.parse(ok("docker", composeArgs(["exec", "-T", "api", "node", "--input-type=module", "-e", launch, ids.parent]), { cwd: dir }));
      assert.deepEqual(found, { agentId: agent, process: { pid: 700, created_time: "1798192800123456789", image_path: "C:\\Probe\\parent.exe" } });
    });
  });

  // SPEC-041 §Data contracts §1 and §Operational §7.
  describe("cmdview_ac_008 and cmdview_ac_009: the api's ClickHouse user reads the command lines through a second view", () => {
    const agent = randomUUID();
    const ids = { start: randomUUID(), end: randomUUID(), connection: randomUUID(), logon: randomUUID(), alert: randomUUID(), incident: randomUUID() };
    const asApi = (query, ...options) => clickhouseAnswer(clickhouse("cg_api", env.get("CG_CH_API_PASSWORD"), query, ...options));
    let session;
    let time;
    /** The three routes, and what each answers of the one start. */
    const line = () => ({ agent_id: agent, event_id: ids.start, event_time: time, state: "line", command_line: "probe.exe --seen", redacted: true, possibly_truncated: false });
    const routes = () => [
      [`/v1/alerts/${ids.alert}/command-lines`, { items: [line()], more: false }],
      [`/v1/incidents/${ids.incident}/command-lines`, { items: [line()], more: false }],
      [`/v1/events/${ids.start}/command-line?${new URLSearchParams({ agent_id: agent, event_time: time })}`, line()],
    ];
    const assertRoutesAnswer = () => {
      for (const [path, body] of routes()) {
        const r = apiGet(path, session);
        assert.equal(r.status, 200, `${path}: ${r.body}`);
        assert.deepEqual(JSON.parse(r.body), body, path);
      }
    };

    // One start, stored twice as a delivery repeated stores it, and an event of each other kind with a
    // text where a line would be.
    before(async () => {
      asAdmin("SYSTEM STOP MERGES cyberguard.cges_events");
      const row = (id, cls, activity, text) => `('${agent}', '${id}', ${cls}, ${activity}, 1, 'u', 'probe.exe', '${text}', true, false, now64(9))`;
      asAdmin(`INSERT INTO cyberguard.cges_events
        (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, process_command_line, process_cmd_line_redacted, process_kernel_record_unavailable, time) VALUES
        ${row(ids.start, 1007, 1, "probe.exe --seen")}, ${row(ids.end, 1007, 2, "an end")}, ${row(ids.connection, 4001, 1, "a connection")}, ${row(ids.logon, 3002, 1, "a logon")}`);
      asAdmin(`INSERT INTO cyberguard.cges_events SELECT * REPLACE (arrived_at + INTERVAL 1 SECOND AS arrived_at) FROM cyberguard.cges_events WHERE agent_id = '${agent}'`);
      assert.equal(asAdmin(`SELECT count() FROM cyberguard.cges_events WHERE agent_id = '${agent}'`), "8");
      time = asAdmin(`SELECT DISTINCT toString(time) FROM cyberguard.cges_events WHERE event_id = '${ids.start}'`);
      psql(`INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at) VALUES ('${agent}', 'default', '\\x00', 'seeded', now() + interval '1 day')`);
      const cited = [ids.start, ids.end, ids.connection, ids.logon].map((id) => `'${id}'`).join(", ");
      psql(
        `INSERT INTO ingest.alerts (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id, source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time, status)
         VALUES ('${ids.alert}', 'default', '${agent}', 'A probe', 4, 'rule', 'rule.cmdview_ac_008', ARRAY[${cited}]::uuid[], 0.9, 0.9, '{"tactics":["execution"],"techniques":["T1059.001"]}', '${agent}::rule::${ids.alert}', now(), 'new')`,
      );
      psql(
        `INSERT INTO ingest.incidents (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids, grouping_key, window_start)
         VALUES ('${ids.incident}', 'default', '${agent}', 'open', 'A probe', 4, '{"tactics":["execution"],"techniques":["T1059.001"]}', ARRAY['${ids.alert}']::uuid[], 'default::${agent}::${ids.incident}', now())`,
      );
      const signedIn = await login();
      assert.equal(signedIn.status, 200, signedIn.body);
      session = cookiesOf(signedIn).get("__Host-cgsess");
    });
    after(() => asAdmin("SYSTEM START MERGES cyberguard.cges_events"));

    test("cmdview_ac_008: the three routes answer, an event stored twice once, and each reading leaves its row without the line", () => {
      assertRoutesAnswer();
      const rows = psql(`SELECT target_id, detail->>'of', detail->>'agent_id', detail->>'events', detail->>'lines' FROM api.audit_log WHERE action = 'command_line.read' ORDER BY id`).split("\n");
      assert.deepEqual(rows, [[ids.alert, "alert"], [ids.incident, "incident"], [ids.start, "event"]].map(([target, of]) => [target, of, agent, "1", "1"].join("|")));
      assert.equal(psql("SELECT count(*) FROM api.audit_log AS t WHERE position('--seen' in t::text) > 0"), "0");
    });

    test("cmdview_ac_008: the second view gives the starts alone; neither view has a process's user, and the first no line", () => {
      assert.equal(asApi(`SELECT DISTINCT event_id FROM cyberguard_api.process_command_lines WHERE agent_id = '${agent}'`), ids.start);
      for (const column of ["process_user_uid", "subject_user_sid", "class_uid", "image_file_name"]) {
        assert.equal(asApi(`SELECT ${column} FROM cyberguard_api.process_command_lines`), "UNKNOWN_IDENTIFIER", column);
      }
      for (const column of API_EXCLUDED_COLUMNS) {
        assert.equal(asApi(`SELECT ${column} FROM cyberguard_api.cges_events`), "UNKNOWN_IDENTIFIER", column);
      }
      assert.equal(clickhouseAnswer(clickhouse("cg_api_line_view", "", "SELECT 1")), "AUTHENTICATION_FAILED");
    });

    // The administrator, who reads the table, is told by the same questions.
    test("cmdview_ac_008: no setting tells what a column outside the second view holds", () => {
      const column = "process_user_uid";
      const asAdministrator = (query) => clickhouseAnswer(clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), query, "--database", "cyberguard", "--log_queries", "0"));
      assert.deepEqual(commandLineTold(asAdministrator, { column }), COMMAND_LINE_PLACES);
      assert.deepEqual(commandLineTold((query) => asApi(query, "--database", "cyberguard_api", "--log_queries", "0"), { column, from: "process_command_lines" }), []);
    });

    test("cmdview_ac_009: a new installation has the rights the step's check prints; without the view the three routes answer 503 and the rest 200, and the step gives it back", () => {
      const upgrade = readFileSync(join(REPO, "docs/operations/upgrade.md"), "utf8").replaceAll("\r", "");
      const documented = (id) => {
        const block = new RegExp(`<!-- upgrade: ${id} -->\\n\\n\x60\x60\x60sh\\n([\\s\\S]*?)\x60\x60\x60`).exec(upgrade)?.[1];
        assert.ok(block, id);
        return ok("sh", ["-eu", "-c", block], { cwd: dir,
          env: { ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml" } });
      };
      const installed = documented("clickhouse-api-lines-check");
      assert.ok(upgrade.includes(`\n${installed}\n`), installed);

      // What an installation from before has: none of it. The view first, which its user defines.
      for (const statement of [
        "DROP VIEW cyberguard_api.process_command_lines",
        "REVOKE SELECT ON cyberguard_api.process_command_lines FROM cg_api",
        "DROP ROW POLICY cg_api_line_events ON cyberguard.cges_events",
        "DROP USER cg_api_line_view",
        "DROP SETTINGS PROFILE cg_api_line_view_limits",
      ]) asAdmin(statement);
      assert.equal(asAdmin("SHOW GRANTS FOR cg_api"), "GRANT SELECT ON cyberguard_api.cges_events TO cg_api");
      for (const [path] of routes()) {
        const r = apiGet(path, session);
        assert.equal(r.status, 503, path);
        assert.deepEqual(JSON.parse(r.body), { error: "unavailable" }, path);
      }
      const range = new URLSearchParams({ from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date(Date.now() + 60_000).toISOString(), agent_id: agent });
      for (const path of [`/v1/alerts/${ids.alert}`, `/v1/incidents/${ids.incident}`, `/v1/incidents/${ids.incident}/events`, `/v1/events?${range}`, `/v1/events/timeline?${range}`]) {
        assert.equal(apiGet(path, session).status, 200, path);
      }

      // Twice: a step changes nothing when it runs again.
      for (let i = 0; i < 2; i++) {
        assert.equal(documented("clickhouse-api-lines"), "");
        assert.equal(documented("clickhouse-api-lines-check"), installed);
      }
      assertRoutesAnswer();
    });
  });

  test("cmdline_ac_012: a POST accepted, one refused and an insert ClickHouse refuses leave neither the line nor the SID in what ClickHouse keeps", async () => {
    // A line and a SID of each case's own, found whole or not at all.
    const probe = (name) => {
      const [a, b] = randomBytes(8).toString("hex").match(/.{8}/g);
      return { name, line: `cmdline012-${name}-${a}`, sid: `S-1-5-21-${Number.parseInt(a, 16)}-${Number.parseInt(b, 16)}-1001` };
    };
    const [accepted, refused, keptApart, unparsed] = ["accepted", "refused", "kept", "unparsed"].map(probe);
    const event = ({ line, sid }) => {
      const time = String(BigInt(Date.now()) * 1_000_000n);
      return {
        event_id: randomUUID(), class_uid: 1007, activity_id: 1, time,
        process: {
          pid: 4321, uid: `probe:4321:${time}`, name: "probe.exe", created_time: time, parent_pid: 4,
          command_line: `probe.exe ${line} --end`, user: { uid: sid }, image_file_name: "C:\\Probe\\probe.exe",
          cg_cmd_line_redacted: false, cg_cmd_line_possibly_truncated: false, cg_kernel_record_unavailable: false,
        },
      };
    };
    const post = await enrolledAgent();

    const stored = event(accepted);
    assert.equal((await post([stored])).status, 200);
    assert.deepEqual(rowsOf(`SELECT process_command_line AS line, process_user_uid AS sid FROM cyberguard.cges_events WHERE event_id = toUUID('${stored.event_id}')`),
      [{ line: stored.process.command_line, sid: accepted.sid }]);

    // Longer than a line may be (SPEC-021 §Data contracts §2).
    const long = event(refused);
    long.process.command_line = `probe.exe ${refused.line} ${"x".repeat(4096)}`;
    assert.equal((await post([long])).status, 400);

    // ClickHouse quotes the columns a constraint reads, and the constraint itself, whose text is
    // no case's line.
    const apart = event(keptApart);
    asAdmin("ALTER TABLE cyberguard.cges_events ADD CONSTRAINT cmdline_ac_012 CHECK process_command_line NOT LIKE '%cmdline012-kept-%' AND process_user_uid != 'none'");
    try {
      assert.equal((await post([apart])).status, 200);
    } finally {
      asAdmin("ALTER TABLE cyberguard.cges_events DROP CONSTRAINT IF EXISTS cmdline_ac_012");
    }
    const [kept] = rowsOf(`SELECT error_code, base64Decode(element) AS element FROM cyberguard.cges_quarantine WHERE event_id = toUUID('${apart.event_id}')`);
    assert.equal(kept?.error_code, "469", "ClickHouse refused the insert");
    assert.ok(kept.element.includes(keptApart.line) && kept.element.includes(keptApart.sid));

    // The other message that quotes a row, a value that does not parse: ingest's schema lets none
    // through, so the insert is made in its place, as its user and with its setting.
    const insert = `const { INGEST_CH_URL, INGEST_CH_USER, INGEST_CH_PASSWORD, INGEST_CH_DB } = process.env;
      const url = INGEST_CH_URL + "/?" + new URLSearchParams({ database: INGEST_CH_DB, log_queries: "0", query: "INSERT INTO cges_events FORMAT JSONEachRow" });
      const r = await fetch(url, { method: "POST", headers: { "X-ClickHouse-User": INGEST_CH_USER, "X-ClickHouse-Key": INGEST_CH_PASSWORD }, body: process.argv[1] });
      process.stdout.write(r.status + " " + (await r.text()));`;
    const answer = ok("docker", composeArgs(["exec", "-T", "ingest", "node", "--input-type=module", "-e", insert,
      JSON.stringify({ process_pid: "x", process_command_line: `probe.exe ${unparsed.line} --end`, process_user_uid: unparsed.sid })]), { cwd: dir });
    assert.match(answer, /^400 Code: 27\. /);

    asAdmin("SYSTEM FLUSH LOGS");
    const kinds = new Map(["query_log", "text_log", "errors"].map((table) => [`system.${table}`, asAdmin(`SELECT * FROM system.${table} FORMAT JSONEachRow`)]));
    kinds.set("the server's own log", ok("docker", composeArgs(["exec", "-T", "clickhouse", "sh", "-c", "cat /var/log/clickhouse-server/*.log"]), { cwd: dir }));
    kinds.set("the containers' logs", compose(["logs", "--no-color", "clickhouse", "ingest"]).stdout);
    kinds.set("the answer", answer);
    for (const [where, text] of kinds) {
      for (const { name, line, sid } of [accepted, refused, keptApart, unparsed]) {
        assert.ok(!text.includes(line), `${where} holds the line of the case ${name}`);
        assert.ok(!text.includes(sid), `${where} holds the SID of the case ${name}`);
      }
    }
    // Both errors are there, the row's text out of each: the search above had what to find.
    for (const where of ["system.errors", "the server's own log"]) {
      assert.match(kinds.get(where), /Constraint `cmdline_ac_012` for table cyberguard\.cges_events [^\n]*Column values \[hidden\]/, where);
      assert.match(kinds.get(where), /Cannot parse input: expected [^\n]* before \[hidden\]/, where);
    }
  });

  const ttlOf = (table) => {
    const r = clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), `SHOW CREATE TABLE cyberguard.${table} FORMAT TabSeparatedRaw`);
    assert.equal(r.status, 0, r.stderr);
    return (/\nTTL (.*)\n/.exec(r.stdout)?.[1] ?? "").replace(/ DELETE/g, "");
  };
  const ttls = () => ({ cges_events: ttlOf("cges_events"), heartbeats: ttlOf("heartbeats"), cges_quarantine: ttlOf("cges_quarantine") });
  const expected = (p, n, l, h) => ({
    cges_events: [
      `toDateTime(arrived_at) + toIntervalDay(${p}) WHERE class_uid = 1007`,
      `toDateTime(arrived_at) + toIntervalDay(${n}) WHERE class_uid = 4001`,
      `toDateTime(arrived_at) + toIntervalDay(${l}) WHERE class_uid = 3002`,
      `toDateTime(arrived_at) + toIntervalDay(${Math.max(p, n, l)}) WHERE class_uid NOT IN (1007, 4001, 3002)`,
    ].join(", "),
    heartbeats: `toDateTime(arrived_at) + toIntervalDay(${h})`,
    // SPEC-017 Amendment 2026-12-08 (the second), item 4: as cges_events keeps each class, but for
    // class 1007, kept 365 days at most (SPEC-021 §Data contracts §4).
    cges_quarantine: [
      `toDateTime(arrived_at) + toIntervalDay(${Math.min(p, 365)}) WHERE class_uid = 1007`,
      `toDateTime(arrived_at) + toIntervalDay(${n}) WHERE class_uid = 4001`,
      `toDateTime(arrived_at) + toIntervalDay(${l}) WHERE class_uid = 3002`,
      `toDateTime(arrived_at) + toIntervalDay(${Math.max(p, n, l)}) WHERE class_uid NOT IN (1007, 4001, 3002)`,
    ].join(", "),
  });
  const set = (p, n, l, h) =>
    setEnv(dir, { CG_RETENTION_PROCESS_DAYS: String(p), CG_RETENTION_NETWORK_DAYS: String(n), CG_RETENTION_LOGON_DAYS: String(l), CG_RETENTION_HEARTBEAT_DAYS: String(h) });
  const up = () => {
    const r = compose(["up", "-d", "--wait", "--wait-timeout", "300"]);
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}\n${compose(["logs", "--no-color", "--tail", "40", "ingest-migrate", "ingest"]).stdout}`);
  };

  // Last but the restores: it restarts ingest with other periods.
  describe("deploy_ac_011: retention", () => {
    test("with 7, 8, 9 and 10 days the time-to-live says so; with other values at the next up, the new ones, and a row stored before whose arrival is past its new period is gone once merged", () => {
      // Stored under the defaults, 30 days after its arrival: kept for 365 days.
      const id = randomUUID();
      const old = clickhouse(
        "cg_ingest",
        env.get("CG_CH_INGEST_PASSWORD"),
        `INSERT INTO cyberguard.cges_events (org_id, agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time, arrived_at) VALUES ('default', generateUUIDv4(), '${id}', 1007, 1, 1, 'u', 'n', now64(9), now64(3) - INTERVAL 30 DAY)`,
      );
      assert.equal(old.status, 0, old.stderr);
      const count = () =>
        clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), `SELECT count() FROM cyberguard.cges_events WHERE event_id = toUUID('${id}')`).stdout.trim();
      assert.equal(count(), "1");

      set(7, 8, 9, 10);
      up();
      assert.deepEqual(ttls(), expected(7, 8, 9, 10));
      // Past its new period of 7 days: deleted once the table has merged.
      const merged = clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), "OPTIMIZE TABLE cyberguard.cges_events FINAL");
      assert.equal(merged.status, 0, merged.stderr);
      assert.equal(count(), "0");

      set(20, 21, 22, 23);
      up();
      assert.deepEqual(ttls(), expected(20, 21, 22, 23));
    });

    test("a period of 6 or 3651 days stops ingest-migrate before it sets a time-to-live, and stops ingest, each naming the variable", () => {
      const before = ttls();
      for (const [name, value] of [["CG_RETENTION_PROCESS_DAYS", "6"], ["CG_RETENTION_HEARTBEAT_DAYS", "3651"]]) {
        const variable = name.replace(/^CG_/, "INGEST_");
        const previous = readEnv(dir).get(name);
        setEnv(dir, { [name]: value });
        for (const service of ["ingest-migrate", "ingest"]) {
          const r = compose(["run", "--rm", "--no-deps", "-T", service], { timeout: 120_000 });
          assert.equal(r.status, 1, `${service} with ${name}=${value}: ${r.stdout}${r.stderr}`);
          assert.match(r.stderr, new RegExp(`fatal: invalid configuration: ${variable}: `), `${service}: ${r.stderr}`);
        }
        assert.deepEqual(ttls(), before);
        setEnv(dir, { [name]: previous });
      }
    });
  });
  // It replaces the stack by a new one, restored.
  describe("deploy_ac_012: backup and restore", { skip: !AGENT && "set CG_TEST_AGENT to a Linux debug build of cg-agent" }, () => {
    const scripts = { ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml" };
    let files;

    test("backup.sh writes two encrypted files, mode 0700 directory, and leaves no archive on ClickHouse's backup disk", () => {
      assert.ok(prior.agentId && prior.incident, "an agent enrolled (deploy_ac_009) and an incident exists (deploy_ac_010)");
      scripts.COMPOSE_PROJECT_NAME = project;
      const r = run("sh", ["backup.sh"], { cwd: dir, env: scripts });
      assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
      const backups = join(dir, "backups");
      assert.equal(statSync(backups).mode & 0o777, 0o700);
      const names = readdirSync(backups).sort();
      assert.equal(names.length, 2, names.join(", "));
      const pg = names.find((n) => /^cyberguard-postgres-\d{8}T\d{6}Z\.dump\.gpg$/.test(n));
      const ch = names.find((n) => /^cyberguard-clickhouse-\d{8}T\d{6}Z\.zip\.gpg$/.test(n));
      assert.ok(pg && ch, names.join(", "));
      files = { pg: join(backups, pg), ch: join(backups, ch) };
      // No pg_dump header, no zip header: encrypted.
      assert.notEqual(readFileSync(files.pg).subarray(0, 5).toString("latin1"), "PGDMP");
      assert.notEqual(readFileSync(files.ch).subarray(0, 2).toString("latin1"), "PK");
      for (const file of [files.pg, files.ch]) {
        const other = run("gpg", ["--batch", "--quiet", "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase", "not-the-passphrase", "--decrypt", "--output", "/dev/null", file]);
        assert.notEqual(other.status, 0, `${file} opened with another passphrase`);
      }
      // It prints no passphrase.
      assert.doesNotMatch(`${r.stdout}${r.stderr}`, new RegExp(env.get("CG_BACKUP_PASSPHRASE")));
      assert.equal(ok("docker", composeArgs(["exec", "-T", "clickhouse", "ls", "-A", "/backups"]), { cwd: dir }), "");
    });

    test("restore.sh refuses, before it changes anything, a manipulated archive and a stack whose stores are not empty", () => {
      assert.ok(files, "backup.sh ran");
      const running = () =>
        ["proxy", "dashboard", "api", "ingest"].every((name) => states().get(name)?.State === "running");
      // One byte changed in the middle of the encrypted archive: gpg finds it manipulated.
      const tampered = join(dirname(files.ch), "tampered.zip.gpg");
      const bytes = readFileSync(files.ch);
      bytes[bytes.length >> 1] ^= 0x01;
      writeFileSync(tampered, bytes);
      try {
        const bad = run("sh", ["restore.sh", files.pg, tampered], { cwd: dir, env: scripts });
        assert.equal(bad.status, 1, `${bad.stdout}${bad.stderr}`);
        assert.match(bad.stdout, /tampered\.zip\.gpg does not decrypt with this \.env's passphrase, or gpg finds it manipulated/);
        assert.ok(!`${bad.stdout}${bad.stderr}`.includes(env.get("CG_BACKUP_PASSPHRASE")), "restore.sh printed the passphrase");
        assert.ok(running(), "a service was stopped");
      } finally {
        rmSync(tampered, { force: true });
      }
      // The installation that was backed up, still running: its stores are not empty.
      const live = run("sh", ["restore.sh", files.pg, files.ch], { cwd: dir, env: scripts });
      assert.equal(live.status, 1, `${live.stdout}${live.stderr}`);
      assert.match(live.stdout, /Postgres is not empty \(\d+ tables in ingest, api and ai\): restore into a new stack/);
      assert.ok(running(), "a service was stopped");
    });

    test("a new stack with the same .env and restore.sh: the services start, the fingerprints are those printed before, the agent's heartbeats are accepted, the incident is listed", async () => {
      assert.ok(files, "backup.sh ran");
      const down = compose(["down", "-v", "--remove-orphans"]);
      assert.equal(down.status, 0, down.stderr);
      const r = run("sh", ["restore.sh", files.pg, files.ch], { cwd: dir, env: scripts });
      assert.equal(r.status, 0, `${r.stdout}${r.stderr}${compose(["logs", "--no-color", "--tail", "40"]).stdout}`);
      assert.ok(!`${r.stdout}${r.stderr}`.includes(env.get("CG_BACKUP_PASSPHRASE")), "restore.sh printed the passphrase");
      assert.equal(ok("docker", composeArgs(["exec", "-T", "clickhouse", "ls", "-A", "/backups"]), { cwd: dir }), "", "an archive left on the backup disk");

      const s = states();
      for (const name of ["proxy", "dashboard", "api", "ingest", "postgres", "clickhouse", "redis"]) {
        assert.equal(s.get(name)?.Health, "healthy", name);
      }
      for (const name of ["ingest-migrate", "api-migrate", "ai-migrate"]) assert.equal(s.get(name)?.ExitCode, 0, name);

      const forensic = ok("docker", composeArgs(["exec", "-T", "api", "node", "dist/cli/forensic-key.js"]), { cwd: dir }).split("\n")[1];
      assert.equal(forensic, prior.forensicFingerprint);
      const commandKey = ok("docker", composeArgs(["exec", "-T", "api", "node", "dist/cli/command-key.js"]), { cwd: dir });
      assert.equal(commandKey, prior.commandKey);
      const ca = ok("docker", composeArgs(["exec", "-T", "ingest", "node", "dist/cli/export-ca.js"]), { cwd: dir }).split("\n").pop();
      assert.equal(ca, prior.caFingerprint);

      // The enrolled agent, with its certificate and no new enrollment.
      const heartbeats = () =>
        Number(clickhouse("cg_admin", env.get("CG_CH_ADMIN_PASSWORD"), `SELECT count() FROM cyberguard.heartbeats WHERE agent_id = toUUID('${prior.agentId}')`).stdout.trim() || 0);
      const restored = heartbeats();
      assert.ok(restored > 0, "the agent's heartbeats were restored");
      const agent = startAgent(join(prior.agentHome, "agent.toml"));
      try {
        const start = Date.now();
        while (Date.now() - start < 60_000 && heartbeats() <= restored) await new Promise((res) => setTimeout(res, 1000));
        assert.ok(heartbeats() > restored, `no heartbeat accepted after the restore: ${agent.stderr}`);
      } finally {
        await agent.stop();
      }

      const signedIn = await login();
      assert.equal(signedIn.status, 200, signedIn.body);
      const list = apiGet("/v1/incidents", cookiesOf(signedIn).get("__Host-cgsess"));
      assert.equal(list.status, 200, list.body);
      assert.ok(list.body.includes(prior.incident), `${prior.incident} not listed`);
      // The api's view is not in the archive: the new stack's initialisation made it.
      const events = apiGet(`/v1/incidents/${prior.incident}/events`, cookiesOf(signedIn).get("__Host-cgsess"));
      assert.equal(events.status, 200, events.body);
      assert.equal(JSON.parse(events.body).events.length, 1);
    });
  });

  // Last: it replaces the stack by restored ones, and leaves one that must not start.
  describe("cmdline_ac_020: a restore applies the 365 days before a service starts", () => {
    const YEARS = 3650;
    const ROW_TEXT = "cmdline020-row-text";
    const archives = {};
    const scripts = () => ({ ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml" });
    const backup = () => {
      const r = run("sh", ["backup.sh"], { cwd: dir, env: scripts() });
      assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
      const [, pg, ch] = /^backup\.sh: wrote (\S+) and (\S+)$/m.exec(r.stdout);
      return [pg, ch];
    };
    /** restore.sh of `files` into a new stack. */
    const restore = (files) => {
      const down = compose(["down", "-v", "--remove-orphans"]);
      assert.equal(down.status, 0, down.stderr);
      return run("sh", ["restore.sh", ...files], { cwd: dir, env: scripts() });
    };
    const AGES = [366, 364];
    const events = (database = "cyberguard") =>
      rowsOf(`SELECT process_pid AS age, process_command_line AS line, process_user_uid AS sid, process_cmd_line_redacted AS redacted,
        process_cmd_line_possibly_truncated AS truncated, process_kernel_record_unavailable AS unavailable
        FROM ${database}.cges_events WHERE process_name = 'cmdline020.exe' ORDER BY age DESC`);
    const stored = (age) => ({ age, line: `cmdline020.exe --age ${age}`, sid: `S-1-5-21-1-2-3-${age}`, redacted: true, truncated: true, unavailable: false });
    const keptApart = (database = "cyberguard") => Number(asAdmin(`SELECT count() FROM ${database}.cges_quarantine WHERE error_type = 'cmdline020'`));
    const running = () => ["proxy", "dashboard", "api", "ingest"].filter((name) => states().get(name)?.State === "running");

    test("three archives under periods of 3650 days; ClickHouse's RESTORE alone brings an expired line back", async () => {
      set(YEARS, YEARS, YEARS, YEARS);
      up();
      assert.deepEqual(ttls(), expected(YEARS, YEARS, YEARS, YEARS));
      // ClickHouse's own merges empty an expired value within seconds. The two tables start none
      // for a time-to-live, in this stack and in those restored, since an archive keeps a table's
      // settings; and each row is a partition's only one, so no other merge takes it. What empties
      // it after a restore is then restore.sh's.
      for (const table of ["cges_events", "cges_quarantine"]) {
        asAdmin(`ALTER TABLE cyberguard.${table} MODIFY SETTING max_number_of_merges_with_ttl_in_pool = 0`);
      }
      for (const age of AGES) {
        const { line, sid } = stored(age);
        asAdmin(`INSERT INTO cyberguard.cges_events (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time, arrived_at,
            process_command_line, process_user_uid, process_cmd_line_redacted, process_cmd_line_possibly_truncated, process_kernel_record_unavailable)
          VALUES (generateUUIDv4(), generateUUIDv4(), 1007, 1, ${age}, 'u', 'cmdline020.exe', now64(9) - INTERVAL ${age} DAY, now64(3) - INTERVAL ${age} DAY,
            '${line}', '${sid}', true, true, false)`);
      }
      asAdmin(`INSERT INTO cyberguard.cges_quarantine (org_id, agent_id, sequence_number, event_id, class_uid, error_code, error_type, element, arrived_at)
        VALUES ('default', generateUUIDv4(), 1, generateUUIDv4(), 1007, '469', 'cmdline020', 'e30=', now64(3) - INTERVAL 366 DAY)`);
      archives.whole = backup();

      // The control: the same tables restored by ClickHouse alone still hold the expired line,
      // later than its own merges would have needed.
      asAdmin("BACKUP DATABASE cyberguard TO Disk('backups', 'control.zip')");
      asAdmin("RESTORE DATABASE cyberguard AS cg_control FROM Disk('backups', 'control.zip')");
      await new Promise((r) => setTimeout(r, 20_000));
      for (const database of ["cyberguard", "cg_control"]) {
        assert.deepEqual(events(database), AGES.map(stored), database);
        assert.equal(keptApart(database), 1, database);
      }
      asAdmin("DROP DATABASE cg_control SYNC");
      ok("docker", composeArgs(["exec", "-T", "clickhouse", "rm", "/backups/control.zip"]), { cwd: dir });

      // One whose mutation cannot end well: a column's time-to-live reads as a number a text that
      // is none, and ClickHouse's reason quotes that text.
      asAdmin(`INSERT INTO cyberguard.cges_quarantine (org_id, agent_id, sequence_number, event_id, class_uid, error_code, error_type, element)
        VALUES ('default', generateUUIDv4(), 1, generateUUIDv4(), 1007, '${ROW_TEXT}', 'text', 'e30=')`);
      asAdmin("ALTER TABLE cyberguard.cges_quarantine MODIFY COLUMN error_type String TTL toDateTime(toUInt32(error_code)) + toIntervalDay(1) SETTINGS materialize_ttl_after_modify = 0");
      archives.failing = backup();
      asAdmin("ALTER TABLE cyberguard.cges_quarantine MODIFY COLUMN error_type REMOVE TTL");

      // One whose tables lack SPEC-021's time-to-live: the columns with no period, and class 1007
      // kept apart as long as its events.
      for (const column of ["process_command_line", "process_user_uid"]) {
        asAdmin(`ALTER TABLE cyberguard.cges_events MODIFY COLUMN ${column} REMOVE TTL`);
      }
      asAdmin(`ALTER TABLE cyberguard.cges_quarantine MODIFY TTL ${ttlOf("cges_events")} SETTINGS materialize_ttl_after_modify = 0`);
      assert.doesNotMatch(asAdmin("SHOW CREATE TABLE cyberguard.cges_events FORMAT TabSeparatedRaw"), /toIntervalDay\(365\)/);
      assert.deepEqual(events(), AGES.map(stored));
      archives.older = backup();
    });

    for (const [name, title] of [["whole", "an archive of this release"], ["older", "an archive whose tables lack the time-to-live"]]) {
      test(`${title}: when the services start, the expired line and SID are empty, their markers stay, and the element kept apart is gone`, () => {
        assert.ok(archives[name], "the archives were made");
        const r = restore(archives[name]);
        assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
        assert.equal(running().length, 4, running().join(", "));
        assert.deepEqual(events(), [{ ...stored(366), line: "", sid: "" }, stored(364)]);
        assert.equal(keptApart(), 0);
        assert.deepEqual(ttls(), expected(YEARS, YEARS, YEARS, YEARS));
      });
    }

    test("a mutation that cannot end well: restore.sh exits with its message, which quotes no row, and no service runs", () => {
      assert.ok(archives.failing, "the archives were made");
      const r = restore(archives.failing);
      assert.equal(r.status, 1, `${r.stdout}${r.stderr}`);
      assert.equal(
        r.stdout.trimEnd().split("\n").at(-1),
        "restore.sh: the retention failed on cges_quarantine (ClickHouse error 6, CANNOT_PARSE_TEXT); do not start this stack: discard its volumes and restore again",
      );
      const [{ reason }] = rowsOf("SELECT latest_fail_reason AS reason FROM system.mutations WHERE table = 'cges_quarantine' AND NOT is_done");
      assert.ok(reason.includes(ROW_TEXT), `ClickHouse's reason quotes the row: ${reason}`);
      assert.ok(!`${r.stdout}${r.stderr}`.includes(ROW_TEXT), "restore.sh printed a row's text");
      assert.deepEqual(running(), []);
    });
  });
});
