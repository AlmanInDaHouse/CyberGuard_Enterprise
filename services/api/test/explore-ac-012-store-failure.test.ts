import type { AddressInfo } from "node:net";
import { createServer } from "node:net";
import type pg from "pg";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader, createPgPool } from "../src/services.js";
import {
  type ExplorerApp,
  HOUR,
  closedPort,
  counted,
  eventRowsOf,
  explorerApp,
  get,
  isoAt,
  session,
} from "./helpers/explorer.js";

// explore_ac_012 — SPEC-032 §Data contracts §4 and §5: with ClickHouse unreachable, both routes
// answer 503 after their audit row; with Postgres unreachable, 503 with no query. Each store is
// reached through the real client: ClickHouse at a closed port, Postgres through a listener that
// drops every connection.

const ORG = `explore-012-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const ROUTES = [
  ["/v1/events", { from: FROM, to: TO }],
  ["/v1/events/timeline", { from: FROM, to: TO, agent_id: AGENT }],
] as const;

let config: Config;
let noClickHouse: ExplorerApp;
let noPostgres: ExplorerApp;
let queries: () => number;
let deadPool: pg.Pool;
const dropper = createServer((socket) => socket.destroy());

beforeAll(async () => {
  config = inject("apiConfig");
  const chPort = await closedPort();
  noClickHouse = await explorerApp(config, {
    over: {
      ch: createClickHouseReader(
        { ...config, API_CH_URL: `http://127.0.0.1:${chPort}` },
        pino({ level: "silent" }),
      ),
    },
  });
  await new Promise<void>((resolve) => dropper.listen({ host: "127.0.0.1", port: 0 }, resolve));
  const pgPort = (dropper.address() as AddressInfo).port;
  deadPool = createPgPool(`postgres://u:p@127.0.0.1:${pgPort}/db`);
  noPostgres = await explorerApp(config, {
    over: (s) => {
      const c = counted(s.ch);
      queries = c.count;
      return { pg: deadPool, ch: c.ch };
    },
  });
});

afterAll(async () => {
  await noClickHouse?.close();
  await noPostgres?.close();
  await deadPool?.end();
  await new Promise<void>((resolve) => dropper.close(() => resolve()));
});

test.each(ROUTES)(
  "with ClickHouse unreachable, %s answers 503 after its audit row",
  async (path, params) => {
    const { token, userId } = await session(config, "analyst", ORG);
    const res = await get(noClickHouse.app, token, path, params);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(res.headers["cache-control"]).toBe("no-store");
    const rows = await eventRowsOf(config, userId);
    expect(rows.map((r) => r.action)).toEqual([
      path === "/v1/events" ? "events.search" : "events.timeline",
    ]);
  },
);

test.each(ROUTES)(
  "with Postgres unreachable, %s answers 503 with no query",
  async (path, params) => {
    const { token, userId } = await session(config, "analyst", ORG);
    const before = queries();
    const res = await get(noPostgres.app, token, path, params);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(queries()).toBe(before);
    expect(await eventRowsOf(config, userId)).toEqual([]);
  },
);
