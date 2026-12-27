import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { seedFunction, seedInstallation, seedText, withoutAiSchema } from "./helpers/ai.js";
import { buildTestApp } from "./helpers/db.js";
import { insertAlertRow, insertIncidentRow } from "./helpers/read-schema.js";
import { type Principal, request, seedAgent, signedIn } from "./helpers/response.js";

// triage_ac_013 [A] (SPEC-039 §Operational §11; blocks CI): a low mark hides nothing. With every
// event of an alert rated low, the answers of the alerts', the incidents' and the overview's routes
// are byte for byte those of a server without the schema `ai`, and no route filters or sorts by the
// mark. The two reports are PDFs, each with the time it was made, and are left out.

const ORG = `aiapi-013-low-${globalThis.crypto.randomUUID().slice(0, 8)}`;

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let admin: Principal;
let incident = "";
let paths: string[] = [];
const pairs: string[] = [];

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
  admin = await signedIn(config, ORG, "admin");
  await seedFunction(pool);
  await seedInstallation(pool);
  const agentId = await seedAgent(pool, { orgId: ORG });
  const alertIds: string[] = [];
  for (const severityId of [5, 2, 4]) {
    const alertId = globalThis.crypto.randomUUID();
    const sourceEvents: string[] = [];
    for (let i = 0; i < 2; i++) {
      const t = await seedText(pool, { orgId: ORG, agentId, rating: "low", probability: 0.02 });
      sourceEvents.push(t.eventId);
      pairs.push(`${agentId}.${t.eventId}`);
    }
    await insertAlertRow(config, { alertId, agentId, orgId: ORG, severityId, sourceEvents });
    alertIds.push(alertId);
  }
  incident = globalThis.crypto.randomUUID();
  await insertIncidentRow(config, { incidentId: incident, agentId, orgId: ORG, alertIds });
  paths = [
    "/v1/alerts",
    ...alertIds.map((id) => `/v1/alerts/${id}`),
    "/v1/incidents",
    `/v1/incidents/${incident}`,
    `/v1/incidents/${incident}/events`,
    `/v1/incidents/${incident}/forensic-export`,
    `/v1/incidents/${incident}/playbook-executions`,
    `/v1/incidents/${incident}/silences`,
    "/v1/overview",
    "/v1/overview/coverage",
    "/v1/playbook-executions",
  ];
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

/** The answers of `paths`, each with its status. The overview names the time of its read, which is
 *  another at each request whatever else is there: it is the one thing left out. */
async function answers(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const path of paths) {
    const res = await request(app, admin, "GET", path);
    expect(res.statusCode, path).toBe(200);
    out[path] = res.body.replace(/"generated_at":"[^"]+"/, '"generated_at":""');
  }
  return out;
}

describe("triage_ac_013 — a low mark hides nothing", () => {
  test("triage_ac_013 (byte for byte): the alerts', incidents' and overview's answers are those without the schema", async () => {
    const res = await request(app, admin, "GET", `/v1/ai/marks?pairs=${pairs.join(",")}`);
    const { marks } = res.json() as { marks: { rating: string }[] };
    expect(marks.map((m) => m.rating)).toEqual(Array(6).fill("low"));

    const marked = await answers();
    const without = await withoutAiSchema(pool, answers);
    expect(marked).toEqual(without);
    expect((JSON.parse(marked["/v1/alerts"] as string) as { items: unknown[] }).items).toHaveLength(
      3,
    );
  });

  test("triage_ac_013 (no filter, no order): a parameter that names the mark changes no list", async () => {
    for (const path of ["/v1/alerts", "/v1/incidents"]) {
      const plain = await request(app, admin, "GET", path);
      for (const asked of ["rating=high", "mark=high", "ai=high", "sort=rating", "order=mark"]) {
        const res = await request(app, admin, "GET", `${path}?${asked}`);
        expect(res.body, `${path}?${asked}`).toBe(plain.body);
      }
    }
  });
});
