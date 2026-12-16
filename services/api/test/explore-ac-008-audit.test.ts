import type { ClickHouseClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type ExplorerApp,
  HOUR,
  MINUTE,
  chTime,
  counted,
  eventRowsOf,
  explorerApp,
  get,
  insertEvents,
  isoAt,
  refusingAudit,
  session,
} from "./helpers/explorer.js";

// explore_ac_008 — SPEC-032 §Data contracts §5: a search writes one `events.search` row with
// SPEC-008's columns and the parameters given in `detail`, written and committed before the
// query runs: a ClickHouse client that reads `audit_log` when the query reaches it finds the row
// (no two stores' clocks compared). A second page adds `after`; a timeline writes
// `events.timeline`, the agent its target. When the row cannot be written, the request answers 503
// and ClickHouse runs no query.

const ORG = `explore-008-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const PEER = "198.51.100.41";
const EVENTS = Array.from({ length: 3 }, () => globalThis.crypto.randomUUID());

let config: Config;
let h: ExplorerApp;
let refused: ExplorerApp;
let refusedQueries: () => number;
let reader: pg.Pool;
/** For each query the watching client received: whether `audit_log` held its row then. */
const seen = new Map<string, boolean>();

/** A ClickHouse client that, when a query reaches it, reads the audit row of its id first. */
function watching(ch: ClickHouseClient): ClickHouseClient {
  return new Proxy(ch, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (prop !== "query" || typeof value !== "function") return value;
      return async (params: { query_id?: string }) => {
        const id = params.query_id ?? "";
        const r = await reader.query(
          "SELECT 1 FROM audit_log WHERE correlation_id::text = $1 AND action LIKE 'events.%'",
          [id],
        );
        seen.set(id, (r.rowCount ?? 0) === 1);
        return (value as (p: unknown) => unknown).call(target, params);
      };
    },
  });
}

beforeAll(async () => {
  config = inject("apiConfig");
  reader = new pg.Pool({ connectionString: config.API_PG_URL });
  await insertEvents(
    config,
    EVENTS.map((eventId, i) => ({
      eventId,
      agentId: AGENT,
      orgId: ORG,
      time: chTime(isoAt(FROM, (i + 1) * MINUTE)),
      classUid: 1007,
      imageFileName: "C:\\Windows\\System32\\cmd.exe",
    })),
  );
  h = await explorerApp(config, { over: (s) => ({ ch: watching(s.ch) }) });
  refused = await explorerApp(config, {
    over: (s) => {
      const c = counted(s.ch);
      refusedQueries = c.count;
      return { pg: refusingAudit(s.pg), ch: c.ch };
    },
  });
});

afterAll(async () => {
  await h?.close();
  await refused?.close();
  await reader?.end();
});

const EVERY = {
  from: FROM,
  to: TO,
  agent_id: AGENT.toUpperCase(),
  class_uid: ["1007", "4001", "3002"],
  image: "cmd.exe",
  parent_image: "explorer.exe",
  ip: "10.0.0.0/8",
  port: "443",
  process_uid: "uid-1",
  logon_type_id: "3",
  user_uid: "S-1-5-21-1-2-3-1001",
  user_name: "alice",
  user_domain: "CORP",
  limit: "50",
};

test("a search with every filter writes one events.search row with the columns and the detail, before its query", async () => {
  const { token, userId } = await session(config, "admin", ORG);
  const res = await get(h.app, token, "/v1/events", EVERY, PEER);
  expect(res.statusCode).toBe(200);
  const rows = await eventRowsOf(config, userId);
  expect(rows).toHaveLength(1);
  const row = rows[0];
  expect(row).toMatchObject({
    user_id: userId,
    org_id: ORG,
    action: "events.search",
    target_id: AGENT,
    outcome: "ok",
    source_ip: PEER,
  });
  expect(row?.detail).toEqual({
    from: FROM,
    to: TO,
    limit: "50",
    agent_id: AGENT,
    class_uid: "1007,4001,3002",
    image: "cmd.exe",
    parent_image: "explorer.exe",
    ip: "10.0.0.0/8",
    port: "443",
    process_uid: "uid-1",
    logon_type_id: "3",
    user_uid: "S-1-5-21-1-2-3-1001",
    user_name: "alice",
    user_domain: "CORP",
  });
  expect(row?.correlation_id).toMatch(/^[0-9a-f-]{36}$/);
  expect(seen.get(String(row?.correlation_id))).toBe(true);
});

test("a search without an agent has no target, and its limit is the default", async () => {
  const { token, userId } = await session(config, "viewer", ORG);
  await get(h.app, token, "/v1/events", { from: FROM, to: TO });
  const [row] = await eventRowsOf(config, userId);
  expect(row?.target_id).toBeNull();
  expect(row?.detail).toEqual({ from: FROM, to: TO, limit: "100" });
});

test("a second page adds after, the time and the event id its cursor names", async () => {
  const { token, userId } = await session(config, "analyst", ORG);
  const first = await get(h.app, token, "/v1/events", { from: FROM, to: TO, limit: "2" });
  const cursor = first.json().next_cursor as string;
  const named = JSON.parse(Buffer.from(cursor, "base64url").toString()) as {
    t: string;
    id: string;
  };
  const second = await get(h.app, token, "/v1/events", {
    from: FROM,
    to: TO,
    limit: "2",
    cursor,
  });
  expect(second.statusCode).toBe(200);
  const rows = await eventRowsOf(config, userId);
  expect(rows.map((r) => r.action)).toEqual(["events.search", "events.search"]);
  expect(rows[0]?.detail).toEqual({ from: FROM, to: TO, limit: "2" });
  expect(rows[1]?.detail).toEqual({
    from: FROM,
    to: TO,
    limit: "2",
    after: `${named.t},${named.id}`,
  });
  expect(rows[0]?.correlation_id).not.toBe(rows[1]?.correlation_id);
});

test("a timeline writes events.timeline with the agent as its target", async () => {
  const { token, userId } = await session(config, "viewer", ORG);
  const first = await get(h.app, token, "/v1/events/timeline", {
    from: FROM,
    to: TO,
    agent_id: AGENT,
    limit: "2",
  });
  expect(first.statusCode).toBe(200);
  const cursor = first.json().next_cursor as string;
  const named = JSON.parse(Buffer.from(cursor, "base64url").toString()) as {
    t: string;
    id: string;
  };
  await get(h.app, token, "/v1/events/timeline", {
    from: FROM,
    to: TO,
    agent_id: AGENT,
    limit: "2",
    cursor,
  });
  const rows = await eventRowsOf(config, userId);
  expect(rows.map((r) => [r.action, r.target_id, r.outcome])).toEqual([
    ["events.timeline", AGENT, "ok"],
    ["events.timeline", AGENT, "ok"],
  ]);
  expect(rows[0]?.detail).toEqual({ from: FROM, to: TO, limit: "2" });
  expect(rows[1]?.detail).toEqual({
    from: FROM,
    to: TO,
    limit: "2",
    after: `${named.t},${named.id}`,
  });
  expect(seen.get(String(rows[0]?.correlation_id))).toBe(true);
});

test.each([
  ["/v1/events", { from: FROM, to: TO }],
  ["/v1/events/timeline", { from: FROM, to: TO, agent_id: AGENT }],
] as const)(
  "when the row cannot be written, %s answers 503 and ClickHouse runs no query",
  async (path, params) => {
    const { token, userId } = await session(config, "analyst", ORG);
    const before = refusedQueries();
    const res = await get(refused.app, token, path, params);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(refusedQueries()).toBe(before);
    expect(await eventRowsOf(config, userId)).toEqual([]);
  },
);
