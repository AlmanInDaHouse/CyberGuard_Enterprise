import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import {
  getAs,
  seedAgent,
  seedExecution,
  seedIncident,
  sessionOf,
  suitePool,
} from "./helpers/overview.js";

// overview_ac_010 — SPEC-033 §Data contracts §6 and §Operational §2: the org's playbook
// executions. 205 executions page as 200 and 5, in order; the filters by status, playbook and
// time hold; a `running` row started 121 seconds ago is stalled, one started 10 seconds ago is
// not; another org's rows are never listed; the per-incident route answers as before.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-010-${PREFIX}`;
const OTHER = `overview-010-other-${PREFIX}`;
const BASE = Date.parse("2026-10-01T00:00:00.000Z");

interface Item {
  execution_id: string;
  incident_id: string;
  agent_id: string;
  playbook_id: string;
  playbook_version: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  chain_head: string | null;
  steps: { step_id: string; outcome: string; detail: string }[];
  stalled: boolean;
}
interface Page {
  items: Item[];
  next_cursor: string | null;
}

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let token: string;
let incident: string;
let agent: string;
/** The 205 executions' ids, newest first. */
const expected: string[] = [];
let stalledId = "";
let freshId = "";

async function list(query: string): Promise<Page> {
  const res = await getAs(app, token, `/v1/playbook-executions${query}`);
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  return res.json() as Page;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  token = await sessionOf(config, ORG, "viewer");
  agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()" });
  incident = await seedIncident(pool, { orgId: ORG, agentId: agent, createdAt: "now()" });
  // 203 completed or failed, a minute apart from 2026-10-01; every tenth by pb_ten, version 2.
  const ids: string[] = [];
  for (let n = 0; n < 203; n++) {
    ids.push(
      await seedExecution(pool, {
        orgId: ORG,
        incidentId: incident,
        agentId: agent,
        playbookId: n % 10 === 0 ? `pb_ten_${n}` : `pb_n_${n}`,
        playbookVersion: n % 10 === 0 ? 2 : 1,
        startedAt: new Date(BASE + n * 60_000).toISOString(),
        status: n % 3 === 0 ? "failed" : "completed",
      }),
    );
  }
  // Two running: one started 121 seconds ago, one 10 seconds ago.
  stalledId = await seedExecution(pool, {
    orgId: ORG,
    incidentId: incident,
    agentId: agent,
    playbookId: "pb_stalled",
    startedAt: "now() - interval '121 seconds'",
    status: "running",
  });
  freshId = await seedExecution(pool, {
    orgId: ORG,
    incidentId: incident,
    agentId: agent,
    playbookId: "pb_fresh",
    startedAt: "now() - interval '10 seconds'",
    status: "running",
  });
  expected.push(freshId, stalledId, ...ids.reverse());

  const otherAgent = await seedAgent(pool, { orgId: OTHER, lastSeen: "now()" });
  const otherIncident = await seedIncident(pool, {
    orgId: OTHER,
    agentId: otherAgent,
    createdAt: "now()",
  });
  await seedExecution(pool, {
    orgId: OTHER,
    incidentId: otherIncident,
    agentId: otherAgent,
    playbookId: "pb_n_1",
    startedAt: new Date(BASE + 60_000).toISOString(),
  });
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_010 — the org's playbook executions", () => {
  test("205 executions page as 200 and 5, in order, newest first", async () => {
    const first = await list("?limit=200");
    expect(first.items).toHaveLength(200);
    expect(first.next_cursor).not.toBeNull();
    const second = await list(`?limit=200&cursor=${encodeURIComponent(first.next_cursor ?? "")}`);
    expect(second.items).toHaveLength(5);
    expect(second.next_cursor).toBeNull();
    expect([...first.items, ...second.items].map((x) => x.execution_id)).toEqual(expected);
  });

  test("the default page is 50, and the limit is at most 200", async () => {
    expect((await list("")).items).toHaveLength(50);
    expect((await list("?limit=500")).items).toHaveLength(200);
  });

  test("each item as stored, with its incident and agent, and whether it stalled", async () => {
    // The oldest execution, on the second page of 200.
    const { items } = await list("?playbook_id=pb_ten_0");
    const failed = items.find((x) => x.playbook_id === "pb_ten_0");
    expect(failed).toEqual({
      execution_id: expect.any(String),
      incident_id: incident,
      agent_id: agent,
      playbook_id: "pb_ten_0",
      playbook_version: 2,
      status: "failed",
      started_at: "2026-10-01T00:00:00.000Z",
      finished_at: "2026-10-01T00:00:01.000Z",
      chain_head: "b".repeat(64),
      steps: [
        expect.objectContaining({
          step_id: "notify",
          outcome: "failed",
          detail: "the webhook refused",
        }),
      ],
      stalled: false,
    });
  });

  test("a running row started 121 seconds ago is stalled, one started 10 seconds ago is not", async () => {
    const { items } = await list("?status=running");
    expect(items.map((x) => [x.execution_id, x.stalled, x.finished_at, x.chain_head])).toEqual([
      [freshId, false, null, null],
      [stalledId, true, null, null],
    ]);
  });

  test("the filters by status, playbook and time hold", async () => {
    const failed = await list("?status=failed&limit=200");
    expect(failed.items).toHaveLength(68);
    expect(failed.items.every((x) => x.status === "failed")).toBe(true);
    const completed = await list("?status=completed&limit=200");
    expect(completed.items).toHaveLength(135);

    const one = await list("?playbook_id=pb_ten_100");
    expect(one.items.map((x) => x.playbook_id)).toEqual(["pb_ten_100"]);

    // since included, until excluded, on started_at: minutes 10 to 19.
    const since = new Date(BASE + 10 * 60_000).toISOString();
    const until = new Date(BASE + 20 * 60_000).toISOString();
    const window = await list(`?since=${since}&until=${until}`);
    expect(window.items.map((x) => x.started_at)).toEqual(
      Array.from({ length: 10 }, (_, i) => new Date(BASE + (19 - i) * 60_000).toISOString()),
    );
    const both = await list(`?since=${since}&until=${until}&status=failed`);
    expect(both.items.map((x) => x.started_at)).toEqual(
      [18, 15, 12].map((m) => new Date(BASE + m * 60_000).toISOString()),
    );
  });

  test("another org's rows are never listed", async () => {
    const all = await list("?limit=200&playbook_id=pb_n_1");
    expect(all.items.map((x) => x.incident_id)).toEqual([incident]);
  });

  test("the per-incident route answers as before", async () => {
    const res = await getAs(app, token, `/v1/incidents/${incident}/playbook-executions`);
    expect(res.statusCode).toBe(200);
    const body = res.json() as { incident_id: string; executions: Record<string, unknown>[] };
    expect(body.incident_id).toBe(incident);
    expect(body.executions).toHaveLength(205);
    expect(Object.keys(body.executions[0] ?? {}).sort()).toEqual(
      [
        "chain_head",
        "execution_id",
        "finished_at",
        "playbook_id",
        "playbook_version",
        "started_at",
        "status",
        "steps",
      ].sort(),
    );
  });
});
