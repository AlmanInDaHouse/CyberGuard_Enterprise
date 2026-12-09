import { type ClickHouseClient, createClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { StoreUnavailableError } from "../src/errors.js";
import { eventTimelineOf } from "../src/read/queries.js";
import { buildServices } from "../src/services.js";
import { seedSession } from "./helpers/db.js";
import { insertCgesEvent } from "./helpers/events-schema.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./helpers/read-schema.js";

// Debt #193: ClickHouse 24.8 writes an exception raised after a response's first rows into
// the body of its 200, as the JSONEachRow row {"exception": "..."}, and @clickhouse/client
// 1.19.0 returns it as a row. The forensic drill's read of an incident's events fails on it
// as ClickHouse's, so the drill, the export and the report answer 503 (SPEC-010 Amendment
// 2026-10-14), no document is sealed and no audit row records one, and the line logged names
// ClickHouse's code and name, never its text. The exception is made by a client whose
// settings stop a result past LIMIT rows, one row a block on one thread, over events of PAD's
// size: by then ClickHouse has sent its 200 and the first rows, which the precondition checks.
// The client also sets http_write_exception_in_output_format to 0, as a server's profile may:
// the read's own setting keeps the exception a row, without which it would be text that
// fails the read as a JSON parse.

const ORG = `inbody-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const PEER = "198.51.100.231";
/** The client's max_result_rows: a result of more rows ends with ClickHouse's exception. */
const LIMIT = 20;
/** The incident's events. */
const EVENTS = 30;
/** About 100 KB in each event's image: LIMIT rows exceed ClickHouse's 1 MiB response buffer. */
const PAD = "p".repeat(100_000);

let config: Config;
let limited: ClickHouseClient;
let plain: FastifyInstance;
let failing: FastifyInstance;
let incidentId: string;
let eventIds: string[];
const logLines: string[] = [];
const closers: (() => Promise<void>)[] = [];

async function appOn(ch: ClickHouseClient | null): Promise<FastifyInstance> {
  const services = await buildServices(config);
  const built = buildApp(ch === null ? services : { ...services, ch }, {
    level: "info",
    stream: { write: (line: string) => logLines.push(line) },
  });
  await built.ready();
  closers.push(async () => {
    await built.close();
    await services.close();
  });
  return built;
}

async function session(): Promise<{ token: string; userId: string }> {
  const token = `tok-inbody-${globalThis.crypto.randomUUID()}`;
  const userId = globalThis.crypto.randomUUID();
  await seedSession(config, { token, userId, role: "analyst", orgId: ORG });
  return { token, userId };
}

function get(target: FastifyInstance, token: string, path: string) {
  return target.inject({
    method: "GET",
    url: path,
    cookies: { cgsess: token },
    remoteAddress: PEER,
  });
}

async function auditRows(userId: string): Promise<number> {
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    const r = await pool.query("SELECT 1 FROM audit_log WHERE user_id = $1", [userId]);
    return r.rowCount ?? 0;
  } finally {
    await pool.end();
  }
}

beforeAll(async () => {
  config = inject("apiConfig");
  limited = createClient({
    url: config.API_CH_URL,
    username: config.API_CH_USER,
    password: config.API_CH_PASSWORD,
    database: config.API_CH_DB,
    clickhouse_settings: {
      max_result_rows: String(LIMIT),
      result_overflow_mode: "throw",
      max_block_size: "1",
      max_threads: 1,
      preferred_block_size_bytes: "1",
      http_write_exception_in_output_format: 0,
    },
  });
  const agentId = globalThis.crypto.randomUUID();
  const alertId = globalThis.crypto.randomUUID();
  incidentId = globalThis.crypto.randomUUID();
  eventIds = Array.from({ length: EVENTS }, () => globalThis.crypto.randomUUID());
  await ensureAgent(config, agentId, ORG);
  for (const [i, eventId] of eventIds.entries()) {
    await insertCgesEvent(config, {
      agentId,
      eventId,
      orgId: ORG,
      time: `2026-12-09 08:00:${String(i).padStart(2, "0")}.000000000`,
      processPid: 4000 + i,
      imageFileName: `C:\\${PAD}\\child.exe`,
    });
  }
  await insertAlertRow(config, { alertId, agentId, orgId: ORG, sourceEvents: eventIds });
  await insertIncidentRow(config, { incidentId, agentId, orgId: ORG, alertIds: [alertId] });
  plain = await appOn(null);
  failing = await appOn(limited);
});

afterAll(async () => {
  for (const close of closers) await close();
  await limited?.close();
});

test("the precondition: the limited client's read of the events ends with the in-body exception", async () => {
  const rs = await limited.query({
    query: `SELECT toString(event_id) AS event_id, image_file_name FROM cges_events FINAL
            WHERE org_id = {org:String} ORDER BY time ASC, event_id ASC`,
    query_params: { org: ORG },
    format: "JSONEachRow",
    clickhouse_settings: { http_write_exception_in_output_format: 1 },
  });
  const rows = await rs.json<Record<string, unknown>>();
  expect(rows.length).toBeGreaterThan(1);
  expect(Object.keys(rows.at(-1) ?? {})).toEqual(["exception"]);
});

test("the drill answers the incident's events whole through an ordinary client", async () => {
  const { token } = await session();
  const res = await get(plain, token, `/v1/incidents/${incidentId}/events`);
  expect(res.statusCode).toBe(200);
  expect((res.json() as { events: unknown[] }).events).toHaveLength(EVENTS);
});

test("the timeline's read fails as the store's, with ClickHouse's code and name and not its text", async () => {
  const err = await eventTimelineOf(limited, ORG, incidentId, eventIds).then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(StoreUnavailableError);
  const cause = (err as StoreUnavailableError).cause as Error & { code?: unknown; type?: unknown };
  expect(cause).toMatchObject({
    name: "ClickHouseResultError",
    code: "396",
    type: "TOO_MANY_ROWS_OR_BYTES",
  });
  expect(cause.message).not.toContain("Limit for result");
  expect(cause.message).not.toContain("DB::Exception");
});

test.each([
  ["drill", "events", "application/json"],
  ["export", "forensic-export", "application/json"],
  ["report", "report", "application/pdf"],
])("the %s answers 503, with no document and no audit row", async (_name, path, documentType) => {
  const { token, userId } = await session();
  const from = logLines.length;
  const res = await get(failing, token, `/v1/incidents/${incidentId}/${path}`);
  expect(res.statusCode).toBe(503);
  expect(res.json()).toEqual({ error: "unavailable" });
  if (documentType === "application/pdf") {
    expect(res.headers["content-type"]).not.toContain("application/pdf");
  }
  expect(res.body).not.toContain("chain_root");
  expect(res.body).not.toContain("event_id");
  expect(await auditRows(userId)).toBe(0);

  const lines = logLines.slice(from).map((l) => JSON.parse(l) as Record<string, unknown>);
  const store = lines.filter((l) => l.msg === "store unavailable");
  expect(store).toHaveLength(1);
  expect(store[0]?.error).toMatchObject({ type: "ClickHouseResultError", code: "396" });
  for (const line of logLines.slice(from)) {
    expect(line).not.toContain("Limit for result");
    expect(line).not.toContain("DB::Exception");
  }
});
