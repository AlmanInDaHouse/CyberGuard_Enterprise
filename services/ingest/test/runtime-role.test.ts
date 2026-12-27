import { spawnSync } from "node:child_process";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { GenericContainer, type StartedTestContainer, Wait } from "testcontainers";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { buildEnrollApp } from "../src/app.js";
import { type ServerCa, ensureCa } from "../src/ca.js";
import type { Config } from "../src/config.js";
import { runPgMigrations } from "../src/db/migrate.js";
import { upsertIncident } from "../src/detect/incidents.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { Services } from "../src/services.js";
import { insertCgesEvent } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import {
  type RenewAnswer,
  ageAgentCert,
  buildRenewRequest,
  errorOf,
  postRenew,
  startRenewHarness,
  withPair,
} from "./helpers/renew.js";
import {
  channelRow,
  commandResult,
  commandState,
  heartbeat,
  insertOrder,
  enrolled as newAgent,
  orderRow,
} from "./helpers/response.js";
import { POWERSHELL, WINWORD, soarHarness, testPlaybook } from "./helpers/soar.js";
import {
  type AgentIdentity,
  buildSignedEnvelope,
  enroll,
  generateKeyPair,
  postHeartbeat,
} from "./helpers/test-client.js";

// SPEC-023 §Operational §4 — ingest's code runs as `cg_ingest`, its runtime role, with the
// rights ingest's migrations grant and no other: the CA at the first start, a token issued
// by the command, an agent enrolled through the enroll route, a heartbeat's statements, the
// response channel's among them, and a detection cycle that writes an alert, an incident, its cursor and a playbook's
// execution. Against a Postgres started with the bundle's own initialisation
// (deploy/docker/postgres/), ingest's migrations run as `cg_ingest_owner`.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const INIT = join(PACKAGE_DIR, "..", "..", "deploy", "docker", "postgres");
const PASSWORDS = {
  postgres: "runtime-superuser",
  cg_ingest_owner: "runtime-ingest-owner",
  cg_ingest: "runtime-ingest",
  cg_api_owner: "runtime-api-owner",
  cg_api: "runtime-api",
  cg_ai_owner: "runtime-ai-owner",
  cg_ai: "runtime-ai",
} as const;
const ORG = "runtime-role";

let container: StartedTestContainer;
let suite: Config;
let runtime: Config;
let runtimePool: pg.Pool;
let superPool: pg.Pool;
let ca: ServerCa;
let agentId: string;
let enrolled: AgentIdentity;

function url(user: keyof typeof PASSWORDS, schema?: string): string {
  const base = `postgres://${user}:${PASSWORDS[user]}@${container.getHost()}:${container.getMappedPort(5432)}/cyberguard`;
  return schema ? `${base}?options=-c%20search_path%3D${schema}%2Cpublic` : base;
}

beforeAll(async () => {
  suite = inject("ingestConfig");
  container = await new GenericContainer("pgvector/pgvector:pg16")
    .withEnvironment({
      POSTGRES_USER: "postgres",
      POSTGRES_PASSWORD: PASSWORDS.postgres,
      POSTGRES_DB: "cyberguard",
      CG_PG_INGEST_OWNER_PASSWORD: PASSWORDS.cg_ingest_owner,
      CG_PG_INGEST_PASSWORD: PASSWORDS.cg_ingest,
      CG_PG_API_OWNER_PASSWORD: PASSWORDS.cg_api_owner,
      CG_PG_API_PASSWORD: PASSWORDS.cg_api,
      CG_PG_AI_OWNER_PASSWORD: PASSWORDS.cg_ai_owner,
      CG_PG_AI_PASSWORD: PASSWORDS.cg_ai,
    })
    .withCopyDirectoriesToContainer([{ source: INIT, target: "/docker-entrypoint-initdb.d" }])
    .withExposedPorts(5432)
    .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
    .start();
  expect(await runPgMigrations({ INGEST_PG_URL: url("cg_ingest_owner", "ingest") })).toBe(true);
  // The suite's ClickHouse and Redis; this Postgres, as the runtime role.
  runtime = { ...suite, INGEST_PG_URL: url("cg_ingest", "ingest") };
  runtimePool = new pg.Pool({ connectionString: runtime.INGEST_PG_URL });
  superPool = new pg.Pool({ connectionString: url("postgres", "ingest") });
  // The container's stop ends a backend a pool's end left closing.
  runtimePool.on("error", () => {});
  superPool.on("error", () => {});
}, 240_000);

afterAll(async () => {
  await runtimePool?.end();
  await superPool?.end();
  await container?.stop();
});

test("the CA is generated at the first start and loaded at the next", async () => {
  ca = await ensureCa(runtimePool, runtime.INGEST_CA_PASSPHRASE);
  const again = await ensureCa(runtimePool, runtime.INGEST_CA_PASSPHRASE);
  expect(again.caCertPem).toBe(ca.caCertPem);
});

test("issue-token.js issues a token, and the enroll route enrolls an agent with it", async () => {
  const issued = spawnSync(process.execPath, ["--import", "tsx", "src/cli/issue-token.ts"], {
    cwd: PACKAGE_DIR,
    encoding: "utf8",
    env: { ...process.env, INGEST_PG_URL: runtime.INGEST_PG_URL },
    timeout: 60_000,
  });
  expect(issued.status, issued.stderr).toBe(0);
  const token = issued.stdout.trim();

  const app = buildEnrollApp({ pool: runtimePool, ca } as unknown as Services);
  await app.listen({ host: "127.0.0.1", port: 0 });
  try {
    const port = (app.server.address() as AddressInfo).port;
    enrolled = await enroll(`http://127.0.0.1:${port}`, token);
    agentId = enrolled.agentId;
  } finally {
    await app.close();
  }
  const row = await superPool.query("SELECT org_id FROM agents WHERE agent_id = $1", [agentId]);
  expect(row.rows).toEqual([{ org_id: "default" }]);
});

test("an agent's heartbeat, renewal, promotion and copy signal, through the routes", async () => {
  // SPEC-025 §Operational §2 to §4, as the role: the agent's row read, its last_seen and agent
  // block written, a pending certificate stored and promoted, and a copy signal raised.
  const owner = { ...suite, INGEST_PG_URL: url("postgres", "ingest") };
  const harness = await startRenewHarness(runtime);
  try {
    const post = async (identity: AgentIdentity, sequenceNumber: number) =>
      postHeartbeat(harness.heartbeatUrl, {
        caCertPem: harness.caCertPem,
        identity,
        envelope: await buildSignedEnvelope(identity, { sequenceNumber, hostname: "RUNTIME-ROLE" }),
      });
    expect((await post(enrolled, 1)).status).toBe(200);

    // Due for renewal, as the owner role writes it.
    const old = await ageAgentCert(owner, harness.ca, enrolled, 40);
    const newKeys = await generateKeyPair();
    const renewed = await postRenew(harness.heartbeatUrl, {
      caCertPem: harness.caCertPem,
      identity: old,
      envelope: await buildRenewRequest(old, newKeys),
    });
    expect(renewed.status, renewed.bodyText).toBe(200);
    const fresh = await withPair(
      old,
      (JSON.parse(renewed.bodyText) as RenewAnswer).client_certificate,
      newKeys,
    );
    const promoted = await post(fresh, 2);
    expect(promoted.status, promoted.bodyText).toBe(200);
    const superseded = await post(old, 3);
    expect(superseded.status).toBe(403);
    expect(errorOf(superseded)).toBe("agent_superseded");
  } finally {
    await harness.close();
  }
  const row = await superPool.query(
    "SELECT hostname, cert_pem, pending_cert_pem, duplicate_signal FROM agents WHERE agent_id = $1",
    [agentId],
  );
  expect(row.rows[0]).toMatchObject({
    hostname: "RUNTIME-ROLE",
    pending_cert_pem: null,
    duplicate_signal: "superseded_certificate",
  });
});

// SPEC-037 §Data contracts §4 and §Operational §3: the channel's statements, as the role.
test("an agent's state, its orders sent and their reports, through the route", async () => {
  const owner = { ...suite, INGEST_PG_URL: url("postgres", "ingest") };
  const harness = await startRenewHarness(runtime);
  try {
    const identity = await newAgent(harness, owner);
    const order = await insertOrder(superPool, { agentId: identity.agentId, sequence: 1 });
    const answered = await heartbeat(harness, identity, {
      body: { command_state: commandState() },
    });
    expect(answered).toEqual({ status: 200, body: { status: "ok", commands: [order] } });
    expect((await orderRow(superPool, order.command_id)).first_sent_at).not.toBeNull();
    const reported = await heartbeat(harness, identity, {
      body: {
        command_state: commandState({ last_sequence: 1, isolation: "isolated" }),
        command_results: [
          commandResult(order.command_id),
          commandResult(globalThis.crypto.randomUUID(), { outcome: "refused", step: "signature" }),
        ],
      },
    });
    expect(reported).toEqual({ status: 200, body: { status: "ok" } });
    expect(await orderRow(superPool, order.command_id)).toMatchObject({ outcome: "done" });
    const row = await channelRow(superPool, identity.agentId);
    expect(row).toMatchObject({ command_sequence: "1", isolation: "isolated" });
    expect(row.command_signature_refused_at).not.toBeNull();
  } finally {
    await harness.close();
  }
});

test("a detection cycle writes an alert, an incident, its cursor and a playbook's execution", async () => {
  await superPool.query("UPDATE agents SET org_id = $1 WHERE agent_id = $2", [ORG, agentId]);
  await insertCgesEvent(suite, {
    agentId,
    orgId: ORG,
    eventId: globalThis.crypto.randomUUID(),
    activityId: 1,
    processPid: 9100,
    processName: "winword.exe",
    imageFileName: WINWORD,
    time: "2026-10-23 10:00:00.000000000",
  });
  await insertCgesEvent(suite, {
    agentId,
    orgId: ORG,
    eventId: globalThis.crypto.randomUUID(),
    activityId: 1,
    processPid: 9101,
    processName: "powershell.exe",
    imageFileName: POWERSHELL,
    processParentPid: 9100,
    time: "2026-10-23 10:00:01.000000000",
  });
  const harness = soarHarness(runtime, [
    testPlaybook({ steps: [{ id: "isolate", action: "agent.isolate", mode: "dry_run" }] }),
  ]);
  try {
    await runDetectionCycle(detectConfig(runtime, ORG), undefined, harness.soar);
  } finally {
    await harness.close();
  }
  const counts = await superPool.query<{
    alerts: string;
    incidents: string;
    cursors: string;
    runs: string;
  }>(
    `SELECT (SELECT count(*) FROM alerts WHERE agent_id = $1) AS alerts,
            (SELECT count(*) FROM incidents WHERE org_id = $2) AS incidents,
            (SELECT count(*) FROM detect_watermark WHERE org_id = $2) AS cursors,
            (SELECT count(*) FROM playbook_executions WHERE org_id = $2 AND status <> 'running') AS runs`,
    [agentId, ORG],
  );
  expect(counts.rows[0]).toEqual({ alerts: "1", incidents: "1", cursors: "1", runs: "1" });
});

// SPEC-026 §Data contracts §1 and §Operational §7: with ingest's `UPDATE` on incidents
// narrowed to the columns grouping writes, grouping's update runs as `cg_ingest` and
// accumulates the techniques, and an alert of a closed incident's key opens a new one.
test("grouping's update and a closed incident's new one, as cg_ingest", async () => {
  const org = `${ORG}-0011`;
  await superPool.query("UPDATE agents SET org_id = $1 WHERE agent_id = $2", [org, agentId]);
  const alert = (techniques: string[]) => ({
    alertId: globalThis.crypto.randomUUID(),
    orgId: org,
    agentId,
    cgMitre: { tactics: ["execution"], techniques },
    eventTime: "2026-10-23 11:00:00.000000000",
    severityId: 4,
  });
  const first = await upsertIncident(detectConfig(runtime, org), alert(["T1059.001"]));
  const joined = await upsertIncident(detectConfig(runtime, org), alert(["T1204.002"]));
  expect([first.created, joined.created]).toEqual([true, false]);
  expect(joined.incidentId).toBe(first.incidentId);
  await superPool.query("UPDATE incidents SET status = 'resolved' WHERE incident_id = $1", [
    first.incidentId,
  ]);
  const reopened = await upsertIncident(detectConfig(runtime, org), alert(["T1059.001"]));
  expect(reopened.created).toBe(true);
  const rows = await superPool.query<{ status: string; techniques: string[]; n: number }>(
    `SELECT status, cg_mitre -> 'techniques' AS techniques, cardinality(alert_ids) AS n
       FROM incidents WHERE org_id = $1 ORDER BY created_at`,
    [org],
  );
  expect(rows.rows).toEqual([
    { status: "resolved", techniques: ["T1059.001", "T1204.002"], n: 2 },
    { status: "open", techniques: ["T1059.001"], n: 1 },
  ]);
});
