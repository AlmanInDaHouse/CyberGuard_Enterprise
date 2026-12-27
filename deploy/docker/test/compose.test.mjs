// SPEC-023 deploy_ac_001, the compose's contract, over `docker compose config
// --no-interpolate` of the bundle as the repository holds it (§Operational §1, §Data
// contracts §2), with its Amendment 2026-10-25 (items 5 and 6) and its second Amendment
// 2026-10-26 (items 3 and 4), whose project name and app network's addresses are also read
// rendered, over copies of the bundle with a test .env. The published bundle's digests are the
// release dry run's; the Dockerfiles' pins are images.test.mjs's.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { BUNDLE, SECRETS, copyBundle, ok } from "./lib.mjs";

/** The environment without the variables a shell may set that Compose would read first. */
function composeEnv() {
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (name.startsWith("COMPOSE_") || name.startsWith("CG_")) delete env[name];
  }
  return env;
}

const config = JSON.parse(
  ok("docker", ["compose", "-f", join(BUNDLE, "docker-compose.yml"), "--profile", "ai", "config", "--no-interpolate", "--format", "json"], {
    cwd: BUNDLE,
    env: composeEnv(),
  }),
);

/** The compose rendered in a copy of the bundle whose .env holds `vars` beside the secrets. */
function rendered(vars = {}) {
  const dir = copyBundle();
  const lines = [
    "CG_DASHBOARD_HOSTNAME=cg.example.test",
    "CG_AGENT_SERVER_NAMES=cg.example.test",
    ...SECRETS.map((s) => `${s}=${"a".repeat(64)}`),
    ...Object.entries(vars).map(([k, v]) => `${k}=${v}`),
  ];
  writeFileSync(join(dir, ".env"), `${lines.join("\n")}\n`);
  // The bundle's own compose alone, as an operator runs it (no -p, no -f).
  return JSON.parse(ok("docker", ["compose", "config", "--format", "json"], { cwd: dir, env: composeEnv() }));
}

/** Whether an IPv4 address lies within a CIDR block. */
function within(ip, cidr) {
  const toInt = (a) => a.split(".").reduce((n, o) => n * 256 + Number(o), 0);
  const [base, bits] = cidr.split("/");
  const size = 2 ** (32 - Number(bits));
  return toInt(ip) >= toInt(base) && toInt(ip) < toInt(base) + size;
}
const services = config.services;

const LONG_RUNNING = ["proxy", "dashboard", "api", "ingest", "postgres", "clickhouse", "redis"];
const ONE_SHOTS = ["ingest-migrate", "api-migrate", "ai-migrate"];
/** The AI's reader and its sender, of the profile `ai` (SPEC-039 §Data contracts §1). */
const AI = ["ai", "ai-out"];
const HARDENED = ["proxy", "dashboard", "api", "ingest", ...AI, ...ONE_SHOTS];
const STORES = ["postgres", "clickhouse", "redis"];

/** A port's published form, `host_ip:published:target`, as the compose writes it. */
function ports(name) {
  return (services[name].ports ?? []).map((p) => {
    if (typeof p === "string") {
      // A `${…}` holds colons of its own (`:-`), so the three parts are read whole.
      const m = /^(\$\{[^}]*\}|[^:]*):(\$\{[^}]*\}|[0-9]+):([0-9]+)$/.exec(p);
      assert.ok(m, `a port the test cannot read: ${p}`);
      return { host_ip: m[1], published: m[2], target: m[3] };
    }
    return { target: String(p.target), published: String(p.published), host_ip: p.host_ip };
  });
}

/** Every environment value of a service, as one map. */
const env = (name) => services[name].environment ?? {};

test("the project is cyberguard-enterprise (Amendment 2026-10-25, item 5)", () => {
  assert.equal(config.name, "cyberguard-enterprise");
});

test("the seven services, the AI's two and the three one-shots, and no other", () => {
  assert.deepEqual(Object.keys(services).sort(), [...LONG_RUNNING, ...AI, ...ONE_SHOTS].sort());
});

test("published ports: the proxy's two and ingest's two, each on CG_BIND_ADDRESS", () => {
  const published = Object.keys(services).flatMap((name) => ports(name).map((p) => ({ name, ...p })));
  assert.deepEqual(
    published.map((p) => `${p.name} ${p.published}->${p.target}`).sort(),
    [
      "ingest ${CG_ENROLL_PORT:-8444}->8080",
      "ingest ${CG_HEARTBEAT_PORT:-8443}->8443",
      "proxy ${CG_HTTPS_PORT:-443}->8443",
      "proxy ${CG_HTTP_PORT:-80}->8080",
    ],
  );
  for (const p of published) assert.equal(p.host_ip, "${CG_BIND_ADDRESS:-0.0.0.0}", `${p.name}`);
});

test("edge, app, data and ai-link are internal; public, agents and ai-net are not", () => {
  for (const n of ["edge", "app", "data", "ai-link"]) assert.equal(config.networks[n]?.internal, true, n);
  for (const n of ["public", "agents", "ai-net"]) assert.notEqual(config.networks[n]?.internal, true, n);
});

test("the api on no non-internal network, the dashboard not on data, the one-shots on data alone", () => {
  const nets = (name) => Object.keys(services[name].networks ?? {});
  for (const n of nets("api")) assert.equal(config.networks[n].internal, true, `api on ${n}`);
  assert.ok(!nets("dashboard").includes("data"));
  for (const name of ONE_SHOTS) assert.deepEqual(nets(name), ["data"], name);
  assert.deepEqual(nets("proxy").sort(), ["edge", "public"]);
  assert.deepEqual(nets("ingest").sort(), ["agents", "data"]);
});

test("the dashboard's address on app and API_TRUSTED_PROXIES come from one variable (the second Amendment 2026-10-26, item 4)", () => {
  const address = services.dashboard.networks.app?.ipv4_address;
  assert.equal(address, "${CG_DASHBOARD_APP_ADDRESS:-10.254.254.2}");
  assert.equal(env("api").API_TRUSTED_PROXIES, address);
  const [{ subnet, ip_range: range }] = config.networks.app.ipam.config;
  assert.equal(subnet, "${CG_APP_SUBNET:-10.254.254.0/28}");
  assert.equal(range, "${CG_APP_IP_RANGE:-10.254.254.8/29}");
});

for (const [what, vars] of [
  ["by default", {}],
  [
    "with other values in .env",
    { CG_APP_SUBNET: "10.99.0.0/28", CG_APP_IP_RANGE: "10.99.0.8/29", CG_DASHBOARD_APP_ADDRESS: "10.99.0.2" },
  ],
]) {
  test(`rendered ${what}: the dashboard's address is in the subnet, outside the range Docker hands out, and the one API_TRUSTED_PROXIES names`, () => {
    const c = rendered(vars);
    const address = c.services.dashboard.networks.app.ipv4_address;
    const [{ subnet, ip_range: range }] = c.networks.app.ipam.config;
    if (vars.CG_APP_SUBNET) {
      assert.deepEqual([subnet, range, address], [vars.CG_APP_SUBNET, vars.CG_APP_IP_RANGE, vars.CG_DASHBOARD_APP_ADDRESS]);
    }
    assert.equal(c.services.api.environment.API_TRUSTED_PROXIES, address);
    // In the subnet, and not in its dynamic range, which the api, joining first, draws from.
    assert.ok(within(address, subnet), `${address} not in ${subnet}`);
    assert.ok(!within(address, range), `${address} in the dynamic range ${range}`);
  });
}

test("in another directory the project, its volumes and networks keep their names; COMPOSE_PROJECT_NAME in .env renames them (the second Amendment 2026-10-26, item 3)", () => {
  const c = rendered();
  assert.equal(c.name, "cyberguard-enterprise");
  for (const [key, volume] of Object.entries(c.volumes)) assert.equal(volume.name, `cyberguard-enterprise_${key}`);
  for (const [key, network] of Object.entries(c.networks)) assert.equal(network.name, `cyberguard-enterprise_${key}`);
  const other = rendered({ COMPOSE_PROJECT_NAME: "cgother" });
  assert.equal(other.name, "cgother");
  for (const [key, volume] of Object.entries(other.volumes)) assert.equal(volume.name, `cgother_${key}`);
  for (const [key, network] of Object.entries(other.networks)) assert.equal(network.name, `cgother_${key}`);
});

test(".env.example sets the app network's three variables to the compose's defaults (the second Amendment 2026-10-26, item 4)", () => {
  // setup.sh writes .env from it, so its values are the ones an installation runs with.
  const example = new Map(
    readFileSync(join(BUNDLE, ".env.example"), "utf8")
      .split("\n")
      .filter((l) => /^[A-Z_]+=/.test(l))
      .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]),
  );
  assert.equal(example.get("CG_APP_SUBNET"), "10.254.254.0/28");
  assert.equal(example.get("CG_APP_IP_RANGE"), "10.254.254.8/29");
  assert.equal(example.get("CG_DASHBOARD_APP_ADDRESS"), "10.254.254.2");
  assert.ok(within(example.get("CG_DASHBOARD_APP_ADDRESS"), example.get("CG_APP_SUBNET")));
  assert.ok(!within(example.get("CG_DASHBOARD_APP_ADDRESS"), example.get("CG_APP_IP_RANGE")));
});

test("api-migrate starts when ingest-migrate has completed successfully (the second Amendment 2026-10-26, item 2)", () => {
  assert.equal(services["api-migrate"].depends_on["ingest-migrate"]?.condition, "service_completed_successfully");
  assert.equal(services["api-migrate"].depends_on.postgres?.condition, "service_healthy");
  // The api still starts when both have.
  for (const oneShot of ["ingest-migrate", "api-migrate"]) {
    assert.equal(services.api.depends_on[oneShot]?.condition, "service_completed_successfully");
  }
});

test("ingest, the api, the dashboard, the proxy and the one-shots: non-root, read-only, no capability, no new privileges", () => {
  for (const name of HARDENED) {
    const s = services[name];
    assert.match(s.user ?? "", /^[1-9][0-9]*(:[1-9][0-9]*)?$/, `${name} user`);
    assert.equal(s.read_only, true, `${name} read_only`);
    assert.deepEqual(s.cap_drop, ["ALL"], `${name} cap_drop`);
    assert.ok((s.security_opt ?? []).includes("no-new-privileges:true"), `${name} security_opt`);
    assert.ok((s.tmpfs ?? []).includes("/tmp"), `${name} tmpfs /tmp`);
  }
});

test("log rotation on every service; a health check and a restart policy on every long-running one", () => {
  for (const [name, s] of Object.entries(services)) {
    assert.equal(s.logging?.driver, "json-file", `${name} logging`);
    assert.equal(s.logging?.options?.["max-size"], "10m", `${name} max-size`);
    assert.equal(s.logging?.options?.["max-file"], "5", `${name} max-file`);
  }
  for (const name of [...LONG_RUNNING, ...AI]) {
    assert.ok(services[name].healthcheck?.test?.length, `${name} health check`);
    assert.equal(services[name].restart, "unless-stopped", `${name} restart`);
  }
  for (const name of ONE_SHOTS) {
    assert.equal(services[name].restart, "no", `${name} restart`);
    // The image's health check, the service's, is turned off.
    assert.equal(services[name].healthcheck?.disable, true, `${name} health check`);
  }
});

test("the stores drop NET_RAW, and run their publishers' images pinned by digest", () => {
  for (const name of STORES) assert.ok((services[name].cap_drop ?? []).includes("NET_RAW"), name);
  assert.match(services.postgres.image, /^pgvector\/pgvector:pg16@sha256:[0-9a-f]{64}$/);
  assert.match(services.clickhouse.image, /^clickhouse\/clickhouse-server:24\.8\.14\.39@sha256:[0-9a-f]{64}$/);
  assert.match(services.redis.image, /^valkey\/valkey:9\.1\.2-alpine@sha256:[0-9a-f]{64}$/);
});

test("the product images are named by tag in the repository", () => {
  for (const [name, image] of [
    ["proxy", "proxy"], ["dashboard", "dashboard"], ["api", "api"], ["api-migrate", "api"],
    ["ingest", "ingest"], ["ingest-migrate", "ingest"],
    ["ai", "ai"], ["ai-out", "ai"], ["ai-migrate", "ai"],
  ]) {
    assert.match(services[name].image, new RegExp(`^ghcr\\.io/almanindahouse/cyberguard-${image}:[^@]+$`), name);
  }
});

test("no service sets INGEST_ENROLL_TLS=false", () => {
  for (const [name] of Object.entries(services)) {
    assert.notEqual(String(env(name).INGEST_ENROLL_TLS ?? ""), "false", name);
  }
});

test("every generated secret a container uses is required (${CG_…:?}); CG_BACKUP_PASSPHRASE is in no service", () => {
  // Every string of every service, its environment, command, entrypoint and health check.
  const strings = (v) =>
    typeof v === "string" ? [v] : v && typeof v === "object" ? Object.values(v).flatMap(strings) : [];
  const values = Object.values(services).flatMap(strings);
  for (const secret of SECRETS) {
    const uses = values.filter((v) => v.includes(`\${${secret}`));
    if (secret === "CG_BACKUP_PASSPHRASE") {
      assert.deepEqual(uses, [], secret);
      continue;
    }
    assert.ok(uses.length > 0, `${secret} is used by no container`);
    for (const v of uses) {
      const forms = [...v.matchAll(new RegExp(`\\$\\{${secret}([^}]*)\\}`, "g"))].map((m) => m[1]);
      for (const form of forms) assert.match(form, /^:\?/, `${secret} written \${${secret}${form}}`);
    }
  }
});

// SPEC-039 §Operational §12: the initialisation of each store makes its accounts for the AI. Each
// password reaches that store and the one container that signs in with it.
test("the AI's three passwords reach the stores that make its accounts, the container that uses each, and no other service", () => {
  const holders = (secret) => Object.keys(services).filter((name) => JSON.stringify(services[name]).includes(`\${${secret}`));
  for (const [secret, store, user] of [
    ["CG_PG_AI_OWNER_PASSWORD", "postgres", "ai-migrate"],
    ["CG_PG_AI_PASSWORD", "postgres", "ai"],
    ["CG_CH_AI_PASSWORD", "clickhouse", "ai"],
  ]) {
    assert.deepEqual(holders(secret).sort(), [user, store].sort(), secret);
    assert.match(env(store)[secret], new RegExp(`^\\$\\{${secret}:\\?`));
  }
});

test("CG_SMTP_PASS reaches ingest as ${CG_SMTP_PASS}, with no default", () => {
  assert.equal(env("ingest").INGEST_SMTP_PASS, "${CG_SMTP_PASS}");
});

test("CG_NOTIFY_WEBHOOK_URL reaches ingest as ${CG_NOTIFY_WEBHOOK_URL}, with no default (SPEC-014 Amendment 2026-12-15)", () => {
  assert.equal(env("ingest").INGEST_NOTIFY_WEBHOOK_URL, "${CG_NOTIFY_WEBHOOK_URL}");
  // ingest alone reads it.
  for (const [name, service] of Object.entries(services)) {
    if (name === "ingest") continue;
    assert.equal(JSON.stringify(service).includes("CG_NOTIFY_WEBHOOK_URL"), false, name);
  }
});

test("CG_NOTIFY_WEBHOOK_FORMAT reaches ingest as ${CG_NOTIFY_WEBHOOK_FORMAT:-}, empty in .env.example (SPEC-014 Amendment 2026-12-15)", () => {
  assert.equal(env("ingest").INGEST_NOTIFY_WEBHOOK_FORMAT, "${CG_NOTIFY_WEBHOOK_FORMAT:-}");
  const example = readFileSync(join(BUNDLE, ".env.example"), "utf8");
  assert.match(example, /^CG_NOTIFY_WEBHOOK_FORMAT=\r?$/m);
  assert.match(example, /^CG_NOTIFY_WEBHOOK_URL=\r?$/m);
});

test("each service connects as its runtime credential, each one-shot as its owner (Amendment 2026-10-25, item 6)", () => {
  // Each user with its own password.
  const url = (user, secret) => new RegExp(`^[a-z]+://${user}:\\$\\{${secret}:\\?`);
  assert.match(env("ingest").INGEST_PG_URL, url("cg_ingest", "CG_PG_INGEST_PASSWORD"));
  assert.match(env("ingest-migrate").INGEST_PG_URL, url("cg_ingest_owner", "CG_PG_INGEST_OWNER_PASSWORD"));
  assert.match(env("api").API_PG_URL, url("cg_api", "CG_PG_API_PASSWORD"));
  assert.match(env("api-migrate").API_PG_URL, url("cg_api_owner", "CG_PG_API_OWNER_PASSWORD"));
  assert.equal(env("ingest").INGEST_CH_USER, "cg_ingest");
  assert.match(env("ingest").INGEST_CH_PASSWORD, /^\$\{CG_CH_INGEST_PASSWORD:\?/);
  assert.equal(env("ingest-migrate").INGEST_CH_USER, "cg_admin");
  assert.match(env("ingest-migrate").INGEST_CH_PASSWORD, /^\$\{CG_CH_ADMIN_PASSWORD:\?/);
  assert.equal(env("api").API_CH_USER, "cg_api");
  // The view's database, not the table's (SPEC-021 §Data contracts §7).
  assert.equal(env("api").API_CH_DB, "cyberguard_api");
  assert.match(env("api").API_CH_PASSWORD, /^\$\{CG_CH_API_PASSWORD:\?/);
  assert.match(env("ingest").INGEST_REDIS_URL, url("cg_ingest", "CG_REDIS_INGEST_PASSWORD"));
  assert.match(env("api").API_REDIS_URL, url("cg_api", "CG_REDIS_API_PASSWORD"));
  assert.equal(env("ingest").INGEST_PG_URL.includes("search_path%3Dingest%2Cpublic"), true);
  assert.equal(env("api").API_PG_URL.includes("search_path%3Dapi%2Cpublic"), true);
});

// SPEC-039: what the AI adds to the bundle (§Operational §12). The stack's half is ai.test.mjs's.

const example = readFileSync(join(BUNDLE, ".env.example"), "utf8").split(/\r?\n/);
/** .env.example's lines that set a variable, in order: [name, value]. */
const exampleLines = example
  .filter((l) => /^[A-Z_]+=/.test(l))
  .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]);
const PROFILE_LINE = ["COMPOSE_PROFILES", "${CG_AI_TRIAGE_KEY:+ai}"];

test("triage_ac_002: .env.example has the four variables of the triage, empty, each with what is recommended above it, and the profile's line after the key's", () => {
  const triage = exampleLines.filter(([name]) => name.startsWith("CG_AI_"));
  assert.deepEqual(triage, [
    ["CG_AI_TRIAGE_URL", ""],
    ["CG_AI_TRIAGE_MODEL", ""],
    ["CG_AI_TRIAGE_CA_FILE", ""],
    ["CG_AI_TRIAGE_KEY", ""],
  ]);
  for (const [name] of triage) {
    const above = example.slice(0, example.indexOf(`${name}=`));
    const comment = above.slice(above.findLastIndex((line) => !line.startsWith("#")) + 1);
    assert.ok(comment.some((line) => line.startsWith("# Recommended: ")), name);
  }
  const names = exampleLines.map(([name]) => name);
  assert.deepEqual(exampleLines.find(([name]) => name === "COMPOSE_PROFILES"), PROFILE_LINE);
  assert.ok(names.indexOf("COMPOSE_PROFILES") > names.indexOf("CG_AI_TRIAGE_KEY"), "Compose reads the key first");
});

/** The compose rendered with .env.example's lines of the AI, in their order, and this key. */
const withKey = (key, lines = exampleLines) =>
  rendered(Object.fromEntries(
    lines.filter(([name]) => name.startsWith("CG_AI_") || name === "COMPOSE_PROFILES")
      .map(([name, value]) => [name, name === "CG_AI_TRIAGE_KEY" ? key : value]),
  ));

test("triage_ac_002: with no key neither container nor ai-net exists; with a key all do; with the lines the other way round none does", () => {
  const off = withKey("");
  assert.deepEqual(Object.keys(off.services).sort(), [...LONG_RUNNING, ...ONE_SHOTS].sort());
  assert.equal(off.networks["ai-net"], undefined);
  const on = withKey("a-key-of-the-tests");
  assert.deepEqual(Object.keys(on.services).sort(), [...LONG_RUNNING, ...AI, ...ONE_SHOTS].sort());
  assert.ok(on.networks["ai-net"] && on.networks["ai-link"]);
  // Why the order is held: Compose reads .env from its first line down.
  assert.equal(withKey("a-key-of-the-tests", [...exampleLines].reverse()).services.ai, undefined);
});

test("triage_ac_003: the reader is on data and ai-link, the sender on ai-link and ai-net, and nobody else on either", () => {
  const on = (network) => Object.keys(services).filter((name) => network in (services[name].networks ?? {})).sort();
  assert.deepEqual(Object.keys(services.ai.networks).sort(), ["ai-link", "data"]);
  assert.deepEqual(Object.keys(services["ai-out"].networks).sort(), ["ai-link", "ai-net"]);
  assert.deepEqual(on("ai-link"), ["ai", "ai-out"]);
  assert.deepEqual(on("ai-net"), ["ai-out"]);
  for (const name of [...AI, "ai-migrate"]) assert.deepEqual(ports(name), [], name);
});

test("triage_ac_003: the vendor's key reaches the environment of ai-out alone; ai-migrate is told whether there is one", () => {
  assert.equal(env("ai-out").CG_AI_TRIAGE_KEY, "${CG_AI_TRIAGE_KEY}");
  assert.equal(env("ai-migrate").AI_TRIAGE_HAS_KEY, "${CG_AI_TRIAGE_KEY:+true}");
  const key = "a-key-of-the-tests";
  const on = withKey(key);
  for (const [name, service] of Object.entries(on.services)) {
    assert.equal(JSON.stringify(service).includes(key), name === "ai-out", name);
  }
  assert.equal(on.services["ai-migrate"].environment.AI_TRIAGE_HAS_KEY, "true");
  assert.equal(withKey("").services["ai-migrate"].environment.AI_TRIAGE_HAS_KEY, "");
});

test("SPEC-039: the reader connects as cg_ai and the one-shot as cg_ai_owner; the sender holds no store's address or password", () => {
  const url = (user, secret) => new RegExp(`^[a-z]+://${user}:\\$\\{${secret}:\\?`);
  assert.match(env("ai").AI_PG_URL, url("cg_ai", "CG_PG_AI_PASSWORD"));
  assert.match(env("ai-migrate").AI_PG_URL, url("cg_ai_owner", "CG_PG_AI_OWNER_PASSWORD"));
  assert.equal(env("ai").AI_CH_USER, "cg_ai");
  assert.equal(env("ai").AI_CH_DB, "cyberguard_ai");
  assert.match(env("ai").AI_CH_PASSWORD, /^\$\{CG_CH_AI_PASSWORD:\?/);
  assert.equal(env("ai").AI_SENDER_URL, "http://ai-out:8080");
  assert.deepEqual(Object.keys(env("ai-out")).sort(), ["CG_AI_TRIAGE_CA_FILE", "CG_AI_TRIAGE_KEY", "CG_AI_TRIAGE_MODEL", "CG_AI_TRIAGE_URL"]);
  const days = ["PROCESS", "NETWORK", "LOGON"];
  for (const d of days) assert.equal(env("ai-migrate")[`AI_RETENTION_${d}_DAYS`], env("ingest-migrate")[`INGEST_RETENTION_${d}_DAYS`], d);
});

test("SPEC-039: the sender reads its authority from ai-ca/, mounted read-only; the reader and the one-shot mount nothing", () => {
  const mounts = (name) => (services[name].volumes ?? []).map((v) =>
    typeof v === "string" ? v : `${v.source.replaceAll("\\", "/").replace(/^.*\//, "./")}:${v.target}${v.read_only ? ":ro" : ""}`);
  assert.deepEqual(mounts("ai-out"), ["./ai-ca:/run/cyberguard/ai-ca:ro"]);
  assert.deepEqual(mounts("ai"), []);
  assert.deepEqual(mounts("ai-migrate"), []);
  assert.ok(readFileSync(join(BUNDLE, "ai-ca", "README.md"), "utf8").includes("CG_AI_TRIAGE_CA_FILE"));
});

test("triage_ac_012: ingest, the api and the reader start after ai-migrate and though it fails; it starts after ingest-migrate", () => {
  for (const name of ["ingest", "api", "ai"]) {
    assert.deepEqual(services[name].depends_on["ai-migrate"], { condition: "service_completed_successfully", required: false }, name);
  }
  assert.equal(services["ai-migrate"].depends_on["ingest-migrate"]?.condition, "service_completed_successfully");
  // Nothing of the product waits for the reader or the sender.
  for (const [name, s] of Object.entries(services)) {
    for (const other of AI) assert.ok(!(other in (s.depends_on ?? {})), `${name} waits for ${other}`);
  }
});
