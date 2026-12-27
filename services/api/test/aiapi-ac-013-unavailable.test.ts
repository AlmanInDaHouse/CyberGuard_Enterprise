import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { RECIPIENT, seedFunction, seedInstallation, withoutAiSchema } from "./helpers/ai.js";
import { freshCode } from "./helpers/db.js";
import { type Principal, request, seedAgent, signedIn } from "./helpers/response.js";

// triage_ac_013 [A] (SPEC-039 §Operational §10; blocks CI): with the schema `ai` missing or failing,
// the AI's routes answer 503 `ai_unavailable`, the api starts, and no other route changes. The line
// about it has the error's code and none of its words.

const ORG = `aiapi-013-away-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const EVENT = globalThis.crypto.randomUUID();

let config: Config;
let pool: pg.Pool;
let admin: Principal;
let agent = "";
const lines: string[] = [];

/** An api that starts now, with its log kept. */
async function started(): Promise<{ app: FastifyInstance; services: Services }> {
  const services = await buildServices(config);
  const app = buildApp(services, {
    level: "error",
    stream: { write: (line: string) => void lines.push(line) },
  });
  await app.ready();
  return { app, services };
}

async function askAll(app: FastifyInstance) {
  const totp_code = await freshCode(config, admin.userId);
  const price = {
    input_per_million: "1",
    output_per_million: "1",
    currency: "EUR",
    notice_amount: null,
  };
  return [
    await request(app, admin, "GET", `/v1/ai/marks?pairs=${agent}.${EVENT}`),
    await request(app, admin, "GET", "/v1/ai"),
    await request(app, admin, "POST", "/v1/ai/triage/switch", {
      on: true,
      ...RECIPIENT,
      form_version: 1,
      time_zone: "UTC",
      totp_code,
    }),
    await request(app, admin, "POST", "/v1/ai/triage/switch", { on: false }),
    await request(app, admin, "POST", "/v1/ai/triage/price", price),
    await request(app, admin, "POST", "/v1/ai/copies", { agent_id: agent, event_id: EVENT }),
    await request(app, admin, "GET", `/v1/ai/copies/${EVENT}`),
    await request(app, admin, "GET", `/v1/agents/${agent}/ai`),
  ];
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  admin = await signedIn(config, ORG, "admin");
  agent = await seedAgent(pool, { orgId: ORG });
  await seedFunction(pool);
  await seedInstallation(pool);
});
afterAll(async () => {
  await pool?.end();
});

describe("triage_ac_013 — the schema ai missing or failing", () => {
  test("triage_ac_013 (the schema missing): the api starts, each of the AI's routes is a 503, the others answer", async () => {
    await withoutAiSchema(pool, async () => {
      const { app, services } = await started();
      try {
        for (const res of await askAll(app)) {
          expect(res.statusCode, res.body).toBe(503);
          expect(res.json()).toEqual({ error: "ai_unavailable" });
          expect(res.headers["cache-control"]).toBe("no-store");
        }
        for (const path of ["/v1/alerts", "/v1/incidents", "/v1/overview", `/v1/agents/${agent}`]) {
          expect((await request(app, admin, "GET", path)).statusCode, path).toBe(200);
        }
      } finally {
        await app.close();
        await services.close();
      }
    });
    const rows = await pool.query(
      "SELECT action, outcome FROM audit_log WHERE org_id = $1 AND action LIKE 'ai.%'",
      [ORG],
    );
    expect(rows.rows).toEqual([]);
  });

  test("triage_ac_013 (a table that fails): a 503, a line with the code and not the words, and the next request is answered", async () => {
    const { app, services } = await started();
    lines.length = 0;
    await pool.query("ALTER TABLE ai.event_marks RENAME TO marks_that_fail");
    try {
      const res = await request(app, admin, "GET", "/v1/ai");
      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual({ error: "ai_unavailable" });
    } finally {
      await pool.query("ALTER TABLE ai.marks_that_fail RENAME TO event_marks");
    }
    try {
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain('"code":"42P01"');
      expect(lines[0]).not.toContain("event_marks");
      expect((await request(app, admin, "GET", "/v1/ai")).statusCode).toBe(200);
    } finally {
      await app.close();
      await services.close();
    }
  });
});
