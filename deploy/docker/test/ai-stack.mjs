// What the bundle's tests of the AI share (SPEC-039, its criteria marked [D]): the vendor of the
// tests as a container of the test's own, an image of this version whose AI has passed, and a stack
// brought up from a copy of the bundle, with its database, its events and its pages. No vendor's
// address or key is here, and no text leaves the runner.
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { REPO, TAG, copyBundle, freePort, freshCode, interactive, makeDashboardTls, ok, readEnv, run, setEnv, strongPassword } from "./lib.mjs";

export const VENDOR_NAME = "vendor.test";
export const VENDOR_URL = `https://${VENDOR_NAME}:8443/v1/decide`;
export const MODEL = "clef-test";
export const KEY = "the-key-of-the-bundles-tests-0123456789";
const HOST = "cg.example.test";
/** The kind of data that this version sends: an admin confirms that one, and a switch with another is not on. */
const DATA_VERSION = Number(/^export const DATA_VERSION = (\d+);$/m.exec(readFileSync(join(REPO, "services/ai/src/message/index.ts"), "utf8"))[1]);
/** The services of the product, for which `up --wait` waits whatever the AI does. */
export const PRODUCT = ["ingest", "api", "dashboard", "proxy"];
/** What restore.sh and ai-triage.md give to wait for them alone. */
export const WAIT_FOR_PRODUCT = ["up", "-d", "--wait", "--wait-timeout", "300", "--no-deps", ...PRODUCT];

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** Asks `what` each second until it answers something, for `seconds` at most. */
export async function until(what, seconds, message) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const answer = await what();
    if (answer) return answer;
    if (Date.now() > end) assert.fail(typeof message === "function" ? message() : message);
    await sleep(1000);
  }
}

/** What the tests' own containers run on: Node, from the image under test, so that nothing is pulled. */
const NODE = ["--no-healthcheck", `cyberguard-ai:${TAG}`, "node"];

/**
 * The vendor of services/ai's tests (test/helpers/vendor-container.ts) in a container. It needs the
 * workspace's packages installed, as deploy-ci installs them for the licences. `join` puts it on a
 * stack's ai-net under VENDOR_NAME; until then it is on Docker's own network alone.
 */
export async function startVendor() {
  const name = `cgvendor${randomBytes(4).toString("hex")}`;
  ok("docker", ["run", "-d", "--name", name, "-v", `${REPO}:/repo:ro`, "-w", "/repo/services/ai", "-e", `VENDOR_NAME=${VENDOR_NAME}`,
    ...NODE, "--import", "tsx", "test/helpers/vendor-container.ts"]);
  const logs = () => {
    const r = run("docker", ["logs", name]);
    return `${r.stdout}${r.stderr}`;
  };
  const vendor = {
    name,
    /** Tells it something, or asks how it is. */
    say(path = "", body = {}) {
      const script = `fetch("http://127.0.0.1:9000/${path}", { method: "POST", body: process.argv[1] }).then(async (r) => process.stdout.write(await r.text()))`;
      return JSON.parse(ok("docker", ["exec", name, "node", "-e", script, JSON.stringify(body)]));
    },
    get requests() {
      return vendor.say().requests;
    },
    get connections() {
      return vendor.say().connections;
    },
    join(network) {
      ok("docker", ["network", "connect", "--alias", VENDOR_NAME, network, name]);
    },
    addressOn(network) {
      return ok("docker", ["inspect", "--format", `{{(index .NetworkSettings.Networks "${network}").IPAddress}}`, name]);
    },
    stop() {
      run("docker", ["rm", "-f", name]);
    },
  };
  try {
    await until(() => logs().includes("ready"), 60, () => `the vendor did not start: ${logs()}`);
  } catch (error) {
    vendor.stop();
    throw error;
  }
  return vendor;
}

/**
 * This version's image with a record that passes, made now with the digests of the image itself
 * (SPEC-039 §Operational §13): an image of the test's own, built on the one to be released and never
 * pushed. Its figures are at the bar itself.
 */
export function buildPassedImage() {
  const base = `cyberguard-ai:${TAG}`;
  const own = JSON.parse(ok("docker", ["run", "--rm", "--network", "none", base, "node", "--input-type=module", "-e",
    'const { ownDigests } = await import("/app/dist/evaluation/digests.js"); process.stdout.write(JSON.stringify(ownDigests()));']));
  const record = {
    function: "triage", date: "2027-01-15", model: MODEL, ...own,
    figures: {
      attacks: { total: 10, marked: 9, not_sent: 1 },
      ordinary: { acts: 1000, high: 10, medium_or_high: 50, not_sent: 3 },
      deceived: { marked_without: 20, fell_to_low: 2, not_sent: 0 },
    },
  };
  const dir = mkdtempSync(join(tmpdir(), "cg-ai-passed-"));
  const image = `cyberguard-ai:passed-${randomBytes(4).toString("hex")}`;
  try {
    writeFileSync(join(dir, "evaluation.json"), `${JSON.stringify(record, null, 2)}\n`);
    chmodSync(join(dir, "evaluation.json"), 0o644);
    writeFileSync(join(dir, "Dockerfile"), `FROM ${base}\nCOPY evaluation.json /app/evaluation.json\n`);
    ok("docker", ["build", "-q", "-t", image, dir]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  return image;
}

/** This version's image with its record taken out: a version whose AI has not passed. Never pushed. */
export function buildNotPassedImage() {
  const base = `cyberguard-ai:${TAG}`;
  const user = ok("docker", ["image", "inspect", "--format", "{{.Config.User}}", base]).trim();
  assert.notEqual(user, "", "the image names no user");
  const dir = mkdtempSync(join(tmpdir(), "cg-ai-not-passed-"));
  const image = `cyberguard-ai:not-passed-${randomBytes(4).toString("hex")}`;
  try {
    writeFileSync(join(dir, "Dockerfile"), `FROM ${base}\nUSER 0\nRUN rm -f /app/evaluation.json\nUSER ${user}\n`);
    ok("docker", ["build", "-q", "-t", image, dir]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  return image;
}
export const removeImage = (image) => run("docker", ["image", "rm", "-f", image]);

/** Puts the triage's variables in a bundle's .env, and the vendor's authority in its ai-ca/. */
export function writeKey(dir, vendor) {
  mkdirSync(join(dir, "ai-ca"), { recursive: true });
  chmodSync(join(dir, "ai-ca"), 0o755);
  writeFileSync(join(dir, "ai-ca", "vendor-ca.pem"), vendor.say().ca);
  chmodSync(join(dir, "ai-ca", "vendor-ca.pem"), 0o644);
  setEnv(dir, { CG_AI_TRIAGE_URL: VENDOR_URL, CG_AI_TRIAGE_MODEL: MODEL, CG_AI_TRIAGE_CA_FILE: "vendor-ca.pem", CG_AI_TRIAGE_KEY: KEY });
}

/**
 * What a test does with a stack through docker compose in `dir`; `args` come before each command's
 * own (-p, -f), and `env` is the shell's.
 */
export function stackOf(dir, args = [], env = process.env) {
  const full = (rest) => ["compose", ...args, ...rest];
  const compose = (rest, opts = {}) => run("docker", full(rest), { cwd: dir, env, ...opts });
  const composeOk = (rest) => ok("docker", full(rest), { cwd: dir, env });
  const secret = (name) => readEnv(dir).get(name);
  const stack = {
    dir, compose, composeOk,
    /** The services' states, from `docker compose ps -a`. */
    states() {
      const out = composeOk(["ps", "-a", "--format", "json"]);
      const rows = out.startsWith("[") ? JSON.parse(out) : out.split("\n").filter(Boolean).map((l) => JSON.parse(l));
      return new Map(rows.map((r) => [r.Service, r]));
    },
    logs: (service) => compose(["logs", "--no-color", "--no-log-prefix", service]).stdout,
    psql: (sql) => composeOk(["exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "cyberguard", "-v", "ON_ERROR_STOP=1", "-Atc", sql]),
    clickhouse: (query) => composeOk(["exec", "-T", "clickhouse", "clickhouse-client", "--user", "cg_admin", "--password", secret("CG_CH_ADMIN_PASSWORD"), "-q", query]),
    inspect: (service) => JSON.parse(ok("docker", ["inspect", composeOk(["ps", "-aq", service])]))[0],
    /** A process's start as ingest stores it, that arrives now; returns its id. */
    start(image, line) {
      const id = randomUUID();
      const agent = randomUUID();
      const text = (s) => `'${s.replaceAll("\\", "\\\\").replaceAll("'", "\\'")}'`;
      stack.psql(`INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at, hostname) VALUES ('${agent}', 'default', '\\x00', 'seeded', now() + interval '1 day', 'BUNDLE-AI')`);
      stack.clickhouse(`INSERT INTO cyberguard.cges_events (org_id, agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, image_file_name, time,
          process_command_line, process_user_uid, process_cmd_line_redacted, process_cmd_line_possibly_truncated, process_kernel_record_unavailable)
        VALUES ('default', '${agent}', '${id}', 1007, 1, 4000, 'probe:${id}', ${text(image.slice(image.lastIndexOf("\\") + 1))}, ${text(image)}, now64(9),
          ${text(line)}, 'S-1-5-21-1-2-3-1001', false, false, false)`);
      return id;
    },
    /** An act of its own that no rule matches. */
    quietEvent() {
      quiet += 1;
      return stack.start("C:\\Windows\\System32\\ping.exe", `ping.exe -n ${quiet} localhost`);
    },
    /** One that rule.exec_from_startup_folder matches. */
    matchedEvent: () => stack.start("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\probe.exe", "probe.exe"),
    /** An event's mark, `<state>|<rating>|<reason>`, or nothing. */
    markOf: (event) => stack.psql(`SELECT coalesce(t.state, 'not_rated') || '|' || coalesce(t.rating, '') || '|' || coalesce(t.reason, m.reason, '')
        FROM ai.event_marks m LEFT JOIN ai.texts t USING (text_id) WHERE m.event_id = '${event}'`),
    /** The act of an admin on the switch, as the api's route writes it (SPEC-039 §Operational §6). */
    turnOn: () => stack.psql(`INSERT INTO ai.switches (org_id, function, turned_on, address, model, data_version, form_version, time_zone, user_id)
        VALUES ('default', 'triage', true, '${VENDOR_URL}', '${MODEL}', ${DATA_VERSION}, 1, 'Europe/Madrid', gen_random_uuid())`),
    async marked(event, seconds = 90) {
      return until(() => /^rated\|/.test(stack.markOf(event)) && stack.markOf(event), seconds,
        () => `no rated mark: '${stack.markOf(event)}'\n${stack.logs("ai")}\n${stack.logs("ai-out")}`);
    },
    /** That a rule's alert and its incident come for a new event, within detection's usual time: a
     *  turn each 5 seconds, 5 seconds behind. Returns their ids, the computer's and the rule's. */
    async detects() {
      const event = stack.matchedEvent();
      const rule = "rule.exec_from_startup_folder";
      const [alert, agent] = (await until(() => stack.psql(`SELECT alert_id, agent_id FROM ingest.alerts WHERE '${event}' = ANY (source_events) AND rule_id = '${rule}'`), 30, "no alert")).split("|");
      const incident = await until(() => stack.psql(`SELECT incident_id FROM ingest.incidents WHERE '${alert}' = ANY (alert_ids)`), 15, "no incident");
      return { alert, incident, agent, rule };
    },
    healthy(services = PRODUCT) {
      const s = stack.states();
      for (const name of services) assert.equal(s.get(name)?.Health, "healthy", name);
    },
  };
  let quiet = 0;
  return stack;
}

const PAGES = ["/overview", "/alerts", "/incidents", "/events", "/agents", "/rules", "/playbooks", "/coverage", "/response", "/audit", "/tokens", "/users", "/account"];
/** The pages of one object, of the ids that `detects` returns. */
const pagesOf = ({ alert, incident, agent, rule }) => [`/alerts/${alert}`, `/incidents/${incident}`, `/agents/${agent}`, `/rules/${rule}`];

/** A stack of the test's own: a copy of the bundle, set up and not started. `image`, when given, is
 *  the AI's in place of the one of the commit. */
export async function makeStack() {
  const dir = copyBundle();
  assert.equal(run("sh", ["setup.sh"], { cwd: dir }).status, 1);
  const ports = { https: await freePort(), http: await freePort(), enroll: await freePort(), heartbeat: await freePort() };
  setEnv(dir, {
    CG_DASHBOARD_HOSTNAME: HOST, CG_AGENT_SERVER_NAMES: `${HOST},127.0.0.1`, CG_BIND_ADDRESS: "127.0.0.1",
    CG_HTTPS_PORT: String(ports.https), CG_HTTP_PORT: String(ports.http), CG_ENROLL_PORT: String(ports.enroll), CG_HEARTBEAT_PORT: String(ports.heartbeat),
  });
  const ca = makeDashboardTls(dir, HOST);
  ok("sh", ["setup.sh"], { cwd: dir });
  const project = `cgai${randomBytes(4).toString("hex")}`;
  const overrides = join(dir, "docker-compose.ai-test.yml");
  // The scripts of the bundle and the runbooks' blocks run a plain `docker compose`, so the project
  // and the files come from the environment.
  const env = { ...process.env, COMPOSE_PROJECT_NAME: project, COMPOSE_FILE: "docker-compose.yml:docker-compose.test.yml:docker-compose.ai-test.yml" };
  const stack = stackOf(dir, [], env);
  const admin = { email: "admin@cg.example.test", password: strongPassword(), secret: "" };
  const used = new Set();
  const request = (method, path, { headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const req = httpsRequest({ host: "127.0.0.1", port: ports.https, servername: HOST, ca, method, path, headers: { Host: `${HOST}:${ports.https}`, ...headers } }, (res) => {
      let text = "";
      res.setEncoding("utf8").on("data", (d) => {
        text += d;
      });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: text }));
    });
    req.on("error", reject);
    req.end(body);
  });
  let cookies = "";
  Object.assign(stack, {
    project, env, ports,
    /** Overrides of the AI's services, by name: their image, their environment. */
    override(services) {
      writeFileSync(overrides, JSON.stringify({ services }));
    },
    /** The AI's three services on this image; with none, on the commit's own. */
    useImage: (image, more = {}) => stack.override(Object.fromEntries(["ai", "ai-out", "ai-migrate"].map((s) => [s, { ...(image ? { image } : {}), ...more[s] }]))),
    /** `up -d`, which ends well whatever the AI does, then the wait for the product alone. */
    up() {
      for (const args of [["up", "-d"], WAIT_FOR_PRODUCT]) {
        const r = stack.compose(args);
        assert.equal(r.status, 0, `docker compose ${args.join(" ")}\n${r.stderr}\n${stack.compose(["logs", "--no-color", "--tail", "40"]).stdout}`);
      }
    },
    async createAdmin() {
      const cli = interactive("docker", ["compose", "exec", "-T", "api", "node", "dist/cli/create-user.js", "--email", admin.email], { cwd: dir, env });
      cli.write(admin.password);
      const [uri] = await cli.waitFor(/otpauth:\/\/\S+/);
      admin.secret = new URL(uri).searchParams.get("secret") ?? "";
      cli.write(await freshCode(admin.secret, used));
      cli.child.stdin.end();
      assert.equal(await cli.exited, 0, `${cli.stdout}\n${cli.stderr}`);
    },
    async signIn() {
      const r = await request("POST", "/api/auth/login", {
        headers: { Origin: `https://${HOST}:${ports.https}`, "Content-Type": "application/json" },
        body: JSON.stringify({ email: admin.email, password: admin.password, totp_code: await freshCode(admin.secret, used) }),
      });
      assert.equal(r.status, 200, r.body);
      cookies = (r.headers["set-cookie"] ?? []).map((line) => line.split(";")[0]).join("; ");
    },
    /** Every page of the dashboard opens for the admin who signed in, those of one alert, its incident,
     *  its computer and its rule too. */
    async pagesOpen(detected) {
      for (const page of [...PAGES, ...pagesOf(detected)]) {
        const r = await request("GET", page, { headers: { Cookie: cookies } });
        assert.equal(r.status, 200, `${page}: ${r.status} ${r.headers.location ?? ""}`);
      }
    },
    /** A search of the explorer's for the admin who signed in, over the last hour, as its page sends it. */
    async searches(filter = {}) {
      const r = await request("POST", "/api/events/search", {
        headers: { Origin: `https://${HOST}:${ports.https}`, "Content-Type": "application/json", Cookie: cookies },
        body: JSON.stringify({ from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date(Date.now() + 60_000).toISOString(), ...filter }),
      });
      return { status: r.status, body: JSON.parse(r.body) };
    },
    /** A page of an object that is not there says so, and a 200 above that it was found. */
    async noPageOf(absent) {
      for (const page of pagesOf(absent)) {
        const r = await request("GET", page, { headers: { Cookie: cookies } });
        assert.equal(r.status, 404, page);
      }
    },
    down: () => stack.compose(["--profile", "ai", "down", "-v", "--remove-orphans"]),
  });
  stack.useImage(null);
  return stack;
}

/** Which of these, `<host>:<port>` each, a connection opens to from inside a service's container. */
export function reached(stack, service, targets) {
  const script = `const { connect } = require("net");
    const opens = (target) => new Promise((resolve) => {
      const [host, port] = target.split(":");
      const socket = connect({ host, port: Number(port) });
      socket.on("connect", () => resolve(true)).on("error", () => resolve(false));
      setTimeout(() => resolve(false), 5000);
    });
    const targets = process.argv.slice(1);
    Promise.all(targets.map(opens)).then((open) => {
      process.stdout.write(JSON.stringify(targets.filter((_, i) => open[i])));
      process.exit(0);
    });`;
  // Node looks up half as many names at once as it has threads, 2 of 4, and one that nobody knows can
  // take longer than the 5 seconds: it would hold up a name that is there.
  return JSON.parse(stack.composeOk(["exec", "-T", "-e", "UV_THREADPOOL_SIZE=64", service, "node", "-e", script, ...targets]));
}

/** The subnet of a network, as the runbooks read it. */
export const subnetOf = (network) => ok("docker", ["network", "inspect", "--format", "{{(index .IPAM.Config 0).Subnet}}", network]);

/**
 * Two addresses beyond this host, where something listens on port 443: a container that has a way out
 * reaches them through the host, as it reaches the internet. They are containers on a bridge of their
 * own, and one rule after DOCKER-USER's lets the host pass to it what comes from another, which Docker
 * keeps apart. No address of the internet is needed.
 */
export function makeOutside() {
  const name = `cgoutside${randomBytes(4).toString("hex")}`;
  const containers = [`${name}-1`, `${name}-2`];
  ok("docker", ["network", "create", "-o", "com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected", name]);
  const pass = ["FORWARD", "-d", subnetOf(name), "-j", "ACCEPT"];
  const outside = {
    addresses: [],
    stop() {
      run("iptables", ["-D", ...pass]);
      run("docker", ["rm", "-f", ...containers]);
      run("docker", ["network", "rm", name]);
    },
  };
  try {
    assert.match(ok("iptables", ["-S", "FORWARD", "1"]), /-j DOCKER-USER$/);
    ok("iptables", ["-I", pass[0], "2", ...pass.slice(1)]);
    for (const container of containers) {
      ok("docker", ["run", "-d", "--name", container, "--network", name, ...NODE, "-e", "require('net').createServer((s) => s.destroy()).listen(443)"]);
      outside.addresses.push(ok("docker", ["inspect", "--format", `{{(index .NetworkSettings.Networks "${name}").IPAddress}}`, container]));
    }
  } catch (error) {
    outside.stop();
    throw error;
  }
  return outside;
}

/** A shell block of a runbook, by its mark. */
export function runbook(file, prefix, id) {
  const text = readFileSync(join(REPO, "docs/operations", file), "utf8").replaceAll("\r", "");
  const match = new RegExp(`<!-- ${prefix}: ${id} -->\n\n([ ]*)\x60\x60\x60sh\n([\\s\\S]*?)\n\\1\x60\x60\x60`).exec(text);
  assert.ok(match, `${file}: the block ${id}`);
  return match[2].split("\n").map((l) => l.slice(match[1].length)).join("\n");
}
