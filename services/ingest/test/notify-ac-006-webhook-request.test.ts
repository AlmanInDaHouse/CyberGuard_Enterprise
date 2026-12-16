import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { type AddressInfo, type Socket, createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { notifyIncidentCreated } from "../src/notify/index.js";
import { enrollTestAgent, getAlerts, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { seedOfficeSpawn } from "./helpers/soar.js";
import { loopbackCert } from "./helpers/tls-cert.js";
import { type WebhookListener, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// A prefix drawn per run, so this file's ids name no other file's rows (harness-uuid-literals).
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

// SPEC-014 Amendment 2026-12-15 notify_ac_006 / SC-NTF-006 — the request a receiver
// reads: a POST to the URL's path and query, with the three headers §4 names beside
// those Node's client writes itself, no cookie and no authorization, and, with no
// format set, the generic body of §3, member for member. Two statements of §4 are read
// in a child process, since Node reads their variables at its start: the send reads no
// proxy variable, and it trusts the roots NODE_EXTRA_CA_CERTS adds to Node's.

const TARGET = "/services/T0001/B0002/abcDEF?team=soc&channel=alerts";
const MEMBERS = [
  "text",
  "kind",
  "incident_id",
  "org_id",
  "title",
  "severity_id",
  "severity",
  "rule_ids",
  "agent_id",
  "first_seen",
];
const CAPTIONS = ["Unknown", "Informational", "Low", "Medium", "High", "Critical", "Fatal"];

let config: Config;
let listener: WebhookListener;

beforeAll(async () => {
  config = inject("ingestConfig");
  listener = await webhookListener();
});
afterAll(async () => {
  await listener?.close();
});

test("a POST to the URL's path and query, with its headers and the generic body", async () => {
  const org = "notify-ac-006-request";
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  const { notify } = await webhookCarrier(config, listener.url(TARGET));

  const before = listener.posts.length;
  await runDetectionCycle(detectConfig(config, org), notify);

  const [incident] = await getIncidents(config, { agentId: agent });
  const [alert] = await getAlerts(config, { agentId: agent });
  if (!incident || !alert) throw new Error("no incident");
  const [post] = listener.posts.slice(before);
  if (!post) throw new Error("no POST");
  expect(post.method).toBe("POST");
  expect(post.target).toBe(TARGET);
  expect(post.headers["content-type"]).toBe("application/json; charset=utf-8");
  expect(post.headers["user-agent"]).toBe("CyberGuard");
  expect(post.headers.cookie).toBeUndefined();
  expect(post.headers.authorization).toBeUndefined();
  // Node's client writes Host and Connection; the send adds three, and no other.
  expect([...post.headerNames].sort()).toEqual([
    "connection",
    "content-length",
    "content-type",
    "host",
    "user-agent",
  ]);
  expect(Number(post.headers["content-length"])).toBe(Buffer.byteLength(post.body));

  const body = JSON.parse(post.body) as Record<string, unknown>;
  expect(Object.keys(body)).toEqual(MEMBERS);
  expect(body).toEqual({
    text: `[CyberGuard] New incident ${incident.incident_id}, severity High (4): ${incident.title}`,
    kind: "incident.created",
    incident_id: incident.incident_id,
    org_id: org,
    title: incident.title,
    severity_id: 4,
    severity: "High",
    rule_ids: ["rule.office_spawns_script_host"],
    agent_id: agent,
    first_seen: alert.event_time.toISOString(),
  });
  expect(body.first_seen).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
});

test("severity is OCSF's caption of severity_id, for each of 0 to 6", async () => {
  const { notify } = await webhookCarrier(config, listener.url("/hook/severity"));
  const before = listener.posts.length;
  for (let severityId = 0; severityId <= 6; severityId += 1) {
    await notifyIncidentCreated(notify, {
      incidentId: `${ID_PREFIX}-0000-7000-8000-00000000000${severityId}`,
      orgId: "notify-ac-006-severity",
      title: "execution activity on agent",
      severityId,
      ruleId: "rule.test",
      agentId: "0193b3c0-0000-7000-8000-0000000000aa",
      eventTime: new Date("2026-12-15T10:00:00.123Z"),
    });
  }
  const bodies = listener.bodies().slice(before);
  expect(bodies.map((b) => [b.severity_id, b.severity])).toEqual(
    CAPTIONS.map((caption, id) => [id, caption]),
  );
  expect(bodies.map((b) => b.text)).toEqual(
    CAPTIONS.map(
      (caption, id) =>
        `[CyberGuard] New incident ${ID_PREFIX}-0000-7000-8000-00000000000${id}, severity ${caption} (${id}): execution activity on agent`,
    ),
  );
  expect(new Set(bodies.map((b) => b.first_seen))).toEqual(new Set(["2026-12-15T10:00:00.123Z"]));
});

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const MODULE = pathToFileURL(join(PACKAGE_DIR, "src", "notify", "webhook.ts")).href;

/** The variables a child could read a proxy or extra roots from, left out of its environment. */
const DROPPED = new Set([
  "HTTPS_PROXY",
  "HTTP_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "NODE_USE_ENV_PROXY",
  "NODE_EXTRA_CA_CERTS",
]);

/** The send, in a child: it posts `{}` to CG_TEST_URL and prints `posted` or its error. */
const SEND_IN_CHILD = [
  'const { readFileSync } = await import("node:fs");',
  "const { createWebhookSender } = await import(process.env.CG_TEST_MODULE);",
  "const ca = process.env.CG_TEST_CA_FILE;",
  'const tls = ca ? { tls: { ca: readFileSync(ca, "utf8") } } : {};',
  "const sender = createWebhookSender({ url: process.env.CG_TEST_URL, ...tls });",
  'try { await sender.post("{}", 5000); console.log("posted"); } catch (e) { console.log(e.message); }',
].join("\n");

/** The control: a request through Node's own agent, which the proxy variables route. */
const GLOBAL_AGENT_IN_CHILD = [
  'const { readFileSync } = await import("node:fs");',
  'const { request } = await import("node:https");',
  'const ca = readFileSync(process.env.CG_TEST_CA_FILE, "utf8");',
  'const req = request(process.env.CG_TEST_URL, { method: "POST", ca });',
  'req.on("error", (e) => console.log(e.code));',
  'req.on("response", (res) => console.log(res.statusCode));',
  'req.end("{}");',
].join("\n");

/**
 * `code`, an ES module, run by a child Node that loads the sources through tsx: what it
 * printed. Its stderr is apart: Node 22 warns there that its proxy support is
 * experimental.
 */
function runChild(
  code: string,
  env: Record<string, string>,
): Promise<{ out: string; err: string }> {
  const base = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !DROPPED.has(name.toUpperCase())),
  );
  return new Promise((resolve, reject) => {
    // Not spawnSync: the listener answering the child runs on this process's loop.
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", code], {
      cwd: PACKAGE_DIR,
      env: { ...base, ...env },
      timeout: 20_000,
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk: Buffer) => {
      out += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      err += chunk.toString("utf8");
    });
    child.once("error", reject);
    child.once("exit", () => resolve({ out: out.trim(), err }));
  });
}

/** The listener's certificate in a file, as NODE_EXTRA_CA_CERTS names one. */
async function certFile(): Promise<string> {
  const file = join(mkdtempSync(join(tmpdir(), "cg-hook-ca-")), "ca.pem");
  writeFileSync(file, (await loopbackCert()).cert);
  return file;
}

/** A proxy that counts the connections it is offered and closes each at its first bytes. */
async function countingProxy() {
  let offered = 0;
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
    offered += 1;
    sockets.add(socket);
    socket.on("error", () => {});
    socket.once("data", () => socket.destroy());
    socket.once("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen({ host: "127.0.0.1", port: 0 }, resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    offered: () => offered,
    close: () => {
      for (const socket of sockets) socket.destroy();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test("the send reads no proxy variable: with NODE_USE_ENV_PROXY and HTTPS_PROXY set, it connects to the receiver", async () => {
  const proxy = await countingProxy();
  try {
    const env = {
      NODE_USE_ENV_PROXY: "1",
      HTTPS_PROXY: proxy.url,
      CG_TEST_MODULE: MODULE,
      CG_TEST_URL: listener.url("/hook/proxy"),
      CG_TEST_CA_FILE: await certFile(),
    };
    const before = listener.posts.length;
    const sent = await runChild(SEND_IN_CHILD, env);
    expect(sent.out, sent.err).toBe("posted");
    expect(listener.posts.length - before).toBe(1);
    expect(proxy.offered()).toBe(0);
    // The control: under the same variables, Node's own agent goes to the proxy.
    const control = await runChild(GLOBAL_AGENT_IN_CHILD, env);
    expect(proxy.offered(), `${control.out} ${control.err}`).toBeGreaterThan(0);
    expect(listener.posts.length - before).toBe(1);
  } finally {
    await proxy.close();
  }
});

test("the receiver's certificate is verified against Node's roots and those NODE_EXTRA_CA_CERTS adds", async () => {
  const env = { CG_TEST_MODULE: MODULE, CG_TEST_URL: listener.url("/hook/extra-ca") };
  const before = listener.posts.length;
  // Without the variable, the listener's self-signed certificate is among no roots.
  const refused = await runChild(SEND_IN_CHILD, env);
  expect(refused.out, refused.err).toBe("webhook send failed: DEPTH_ZERO_SELF_SIGNED_CERT");
  const trusted = await runChild(SEND_IN_CHILD, { ...env, NODE_EXTRA_CA_CERTS: await certFile() });
  expect(trusted.out, trusted.err).toBe("posted");
  expect(listener.posts.length - before).toBe(1);
});
