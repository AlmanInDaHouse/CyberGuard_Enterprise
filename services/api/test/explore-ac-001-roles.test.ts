import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type ExplorerApp,
  HOUR,
  MINUTE,
  type Role,
  auditRowsOf,
  chTime,
  counted,
  eventRowsOf,
  explorerApp,
  get,
  insertEvents,
  isoAt,
  queryLogOf,
  session,
} from "./helpers/explorer.js";

// explore_ac_001 — SPEC-032 §Operational §1 and §2: both routes answer every role and refuse a
// request with no session; a viewer's search by a logon's user name or domain is refused with
// 403, recorded as `access.denied` and never run; a viewer's logon rows carry the uid alone, and
// the query ClickHouse logged for that request read neither the name nor the domain; an analyst's
// and an admin's carry both. The timeline takes no such parameter from any role.

const ORG = `explore-001-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const LOGON = globalThis.crypto.randomUUID();
const PROCESS = globalThis.crypto.randomUUID();

let config: Config;
let h: ExplorerApp;
let unqueried: ExplorerApp;
let queries: () => number;

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(config, [
    {
      eventId: LOGON,
      agentId: AGENT,
      orgId: ORG,
      time: chTime(isoAt(FROM, 5 * MINUTE)),
      classUid: 3002,
      userUid: "S-1-5-21-1001-1001-1001-1105",
      userName: "alice",
      userDomain: "CORP",
      logonTypeId: 3,
      srcIp: "10.20.30.40",
    },
    {
      eventId: PROCESS,
      agentId: AGENT,
      orgId: ORG,
      time: chTime(isoAt(FROM, 6 * MINUTE)),
      classUid: 1007,
      processPid: 4100,
      processName: "cmd.exe",
      imageFileName: "C:\\Windows\\System32\\cmd.exe",
    },
  ]);
  h = await explorerApp(config);
  unqueried = await explorerApp(config, {
    over: (s) => {
      const c = counted(s.ch);
      queries = c.count;
      return { ch: c.ch };
    },
  });
});

afterAll(async () => {
  await h?.close();
  await unqueried?.close();
});

const RANGE = { from: FROM, to: TO };

test("both routes answer 200 to each role, and 401 without a session", async () => {
  for (const role of ["admin", "analyst", "viewer"] as Role[]) {
    const { token } = await session(config, role, ORG);
    const search = await get(h.app, token, "/v1/events", RANGE);
    expect(search.statusCode, role).toBe(200);
    const timeline = await get(h.app, token, "/v1/events/timeline", { ...RANGE, agent_id: AGENT });
    expect(timeline.statusCode, role).toBe(200);
  }
  for (const path of ["/v1/events", "/v1/events/timeline"] as const) {
    const res = await get(h.app, null, path, { ...RANGE, agent_id: AGENT });
    expect(res.statusCode, path).toBe(401);
    expect(res.headers["cache-control"], path).toBe("no-store");
    expect(res.json()).toEqual({ error: "unauthorized" });
  }
});

test.each(["user_name", "user_domain"])(
  "a viewer's search with %s answers 403, writes access.denied and no events.search, and runs no query",
  async (param) => {
    const { token, userId } = await session(config, "viewer", ORG);
    const before = queries();
    const res = await get(unqueried.app, token, "/v1/events", {
      ...RANGE,
      class_uid: "3002",
      [param]: "alice",
    });
    expect(res.statusCode).toBe(403);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.json()).toEqual({ error: "forbidden" });
    const rows = await auditRowsOf(config, userId);
    expect(rows.map((r) => r.action)).toEqual(["access.denied"]);
    expect(rows[0]?.detail).toEqual({ reason: "role", route: "GET /v1/events" });
    expect(rows[0]?.outcome).toBe("denied");
    expect(await eventRowsOf(config, userId)).toEqual([]);
    expect(queries()).toBe(before);
  },
);

test("a viewer's search with a bad parameter beside user_name is still the role's 403", async () => {
  const { token, userId } = await session(config, "viewer", ORG);
  const res = await get(h.app, token, "/v1/events", { user_name: "alice", limit: "9999" });
  expect(res.statusCode).toBe(403);
  expect((await auditRowsOf(config, userId)).map((r) => r.action)).toEqual(["access.denied"]);
});

/** The page of logons `role` reads, and the request's id (its row's correlation id). */
async function logonsAs(role: Role) {
  const { token, userId } = await session(config, role, ORG);
  const res = await get(h.app, token, "/v1/events", { ...RANGE, class_uid: "3002" });
  expect(res.statusCode, role).toBe(200);
  const rows = await eventRowsOf(config, userId);
  expect(rows).toHaveLength(1);
  return { items: res.json().items as Record<string, unknown>[], queryId: rows[0]?.correlation_id };
}

test("a viewer's logon rows carry user_uid and null name and domain, and its query read neither column", async () => {
  const { items, queryId } = await logonsAs("viewer");
  expect(items).toHaveLength(1);
  expect(items[0]).toMatchObject({
    event_id: LOGON,
    class_uid: 3002,
    user_uid: "S-1-5-21-1001-1001-1001-1105",
    user_name: null,
    user_domain: null,
  });
  const log = await queryLogOf(config, String(queryId));
  const finished = log.filter((r) => r.type === "QueryFinish");
  expect(finished).toHaveLength(1);
  const columns = finished[0]?.columns ?? [];
  expect(columns.some((c) => c.endsWith(".user_uid"))).toBe(true);
  expect(columns.filter((c) => c.endsWith(".user_name") || c.endsWith(".user_domain"))).toEqual([]);
});

test.each(["analyst", "admin"] as Role[])(
  "an %s's logon rows carry the user's name and domain",
  async (role) => {
    const { items, queryId } = await logonsAs(role);
    expect(items[0]).toMatchObject({
      event_id: LOGON,
      user_uid: "S-1-5-21-1001-1001-1001-1105",
      user_name: "alice",
      user_domain: "CORP",
    });
    const finished = (await queryLogOf(config, String(queryId))).filter(
      (r) => r.type === "QueryFinish",
    );
    expect(finished[0]?.columns.some((c) => c.endsWith(".user_name"))).toBe(true);
  },
);

test.each(["viewer", "analyst"] as Role[])(
  "a %s's timeline with user_name answers 400 bad_request and writes no row",
  async (role) => {
    const { token, userId } = await session(config, role, ORG);
    const res = await get(h.app, token, "/v1/events/timeline", {
      ...RANGE,
      agent_id: AGENT,
      user_name: "alice",
    });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({ error: "bad_request" });
    expect(await auditRowsOf(config, userId)).toEqual([]);
  },
);
