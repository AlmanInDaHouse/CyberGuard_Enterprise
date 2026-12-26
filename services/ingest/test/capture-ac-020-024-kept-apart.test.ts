import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test, vi } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { issueToken } from "./helpers/db.js";
import {
  type AgentIdentity,
  type EnvelopeOptions,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./helpers/test-client.js";

// SPEC-017 capture_ac_020 to 024 — the second Amendment 2026-12-08 (debt #32): an element
// ClickHouse refuses, kept apart. A failure of a block's insert that is neither a lost
// connection nor one of ClickHouse's errors about its own state is isolated by halves; a
// row refused alone is kept apart in `cges_quarantine` when its error is one of ClickHouse's
// about its data or another row of the POST was stored, and the POST is answered 200. The
// tests make ClickHouse refuse the elements they choose with a constraint they add to
// `cges_events`, and drop it after; the suite runs one file at a time (vitest.config.ts).

let config: Config;
let server: IngestServer;
let admin: ClickHouseClient;
/** The heartbeat listener's log, one JSON line each. */
const lines: string[] = [];

beforeAll(async () => {
  config = inject("ingestConfig");
  server = await startIngest(config, { appLogStream: { write: (line) => lines.push(line) } });
  admin = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
});

afterAll(async () => {
  await admin?.close();
  await server?.close();
});

/** Every test POST's elements fall on this day, so that each POST is one block. */
const DAY_START_NS = BigInt(Date.parse("2026-12-01T12:00:00.000Z")) * 1_000_000n;
const SEQUENCE = 4242;

type Element = Record<string, unknown>;

function launch(agentId: string, i: number, name = "probe.exe"): Element {
  const time = (DAY_START_NS + BigInt(i) * 1_000_000n).toString();
  return {
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: 1,
    time,
    process: {
      pid: 4321 + i,
      uid: `${agentId}:${4321 + i}:${time}`,
      name,
      created_time: time,
      parent_pid: 4,
      command_line: "kept-apart-command-line",
      subject_user_sid: "",
      image_file_name: "C:/Probe/probe.exe",
    },
  };
}

function launches(agentId: string, n: number, names: Map<number, string> = new Map()): Element[] {
  return Array.from({ length: n }, (_, i) => launch(agentId, i, names.get(i)));
}

async function fresh(): Promise<AgentIdentity> {
  return enroll(server.enrollUrl, await issueToken(config));
}

async function post(identity: AgentIdentity, opts: EnvelopeOptions) {
  return postHeartbeat(server.heartbeatUrl, {
    caCertPem: server.caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity, {
      ...opts,
      body: { sequence_number: SEQUENCE, ...opts.body },
    }),
  });
}

/** A constraint on `cges_events` for the time of `body`, dropped after it. */
async function withConstraint(expression: string, body: () => Promise<void>): Promise<void> {
  const name = `kept_apart_${globalThis.crypto.randomUUID().replaceAll("-", "")}`;
  await admin.command({
    query: `ALTER TABLE cges_events ADD CONSTRAINT ${name} CHECK ${expression}`,
  });
  try {
    await body();
  } finally {
    await admin.command({ query: `ALTER TABLE cges_events DROP CONSTRAINT IF EXISTS ${name}` });
  }
}

async function rows<T>(query: string, agentId: string): Promise<T[]> {
  const rs = await admin.query({ query, query_params: { id: agentId }, format: "JSONEachRow" });
  return rs.json<T>();
}

async function storedIds(agentId: string): Promise<string[]> {
  const stored = await rows<{ event_id: string }>(
    "SELECT toString(event_id) AS event_id FROM cges_events FINAL WHERE agent_id = toUUID({id:String})",
    agentId,
  );
  return stored.map((r) => r.event_id).sort();
}

interface KeptApart {
  org_id: string;
  agent_id: string;
  sequence_number: string;
  event_id: string;
  class_uid: number;
  error_code: string;
  error_type: string;
  element: string;
}

async function keptApart(agentId: string): Promise<KeptApart[]> {
  // The agent's rows first: an alias named like a column stands for it in WHERE.
  return rows<KeptApart>(
    `SELECT org_id, toString(agent_id) AS agent_id, sequence_number, toString(event_id) AS event_id,
            class_uid, error_code, error_type, base64Decode(element) AS element
       FROM (SELECT * FROM cges_quarantine WHERE agent_id = toUUID({id:String}))
      ORDER BY event_id`,
    agentId,
  );
}

async function orgOf(agentId: string): Promise<string> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<{ org_id: string; last_seen: Date | null }>(
      "SELECT org_id, last_seen FROM agents WHERE agent_id = $1",
      [agentId],
    );
    const row = r.rows[0];
    if (row === undefined) throw new Error(`no agent row for ${agentId}`);
    expect(row.last_seen, "the agent's row is updated").not.toBeNull();
    return row.org_id;
  } finally {
    await pool.end();
  }
}

/**
 * The inserts ClickHouse has failed since it started, its own counter, which it increments as
 * each insert fails. The tests that count read it before and after a POST whose every insert
 * into `cges_events` fails, the heartbeat's insert being stored. (`system.query_log` holds none
 * of them, SPEC-021 §Operational §5.)
 */
async function failedInserts(): Promise<number> {
  const rs = await admin.query({
    query: "SELECT value FROM system.events WHERE event = 'FailedInsertQuery'",
    format: "JSONEachRow",
  });
  const [row] = await rs.json<{ value: string }>();
  return Number(row?.value ?? 0);
}

/** The listener's `error` lines for elements kept apart. */
function keptApartLines(): Record<string, unknown>[] {
  return lines
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .filter((entry) => entry.msg === "cges_events element kept apart");
}

describe("capture_ac_020 — kept apart", () => {
  test("two elements a CHECK refuses are kept apart, the 8 others stored", async () => {
    const identity = await fresh();
    const refused = `refused-${globalThis.crypto.randomUUID()}.exe`;
    const events = launches(
      identity.agentId,
      10,
      new Map([
        [2, refused],
        [7, refused],
      ]),
    );
    const before = keptApartLines().length;
    // The ClickHouse client's own lines, which its default logger writes to the console
    // with ClickHouse's message, which quotes the refused row (SPEC-020 §Operational §7).
    const consoleLines: string[] = [];
    const spies = (["error", "warn", "info", "debug", "log"] as const).map((method) =>
      vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
        consoleLines.push(args.map((a) => (a instanceof Error ? a.message : String(a))).join(" "));
      }),
    );
    try {
      await withConstraint(`process_name != '${refused}'`, async () => {
        const result = await post(identity, { events });
        expect(result.status, result.bodyText).toBe(200);
      });
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    expect(consoleLines.join(" ")).not.toContain(refused);
    const refusedIds = [events[2], events[7]].map((e) => String(e?.event_id));
    expect(await storedIds(identity.agentId)).toEqual(
      events
        .map((e) => String(e.event_id))
        .filter((id) => !refusedIds.includes(id))
        .sort(),
    );
    const org = await orgOf(identity.agentId);
    const apart = await keptApart(identity.agentId);
    expect(apart.map((r) => r.event_id)).toEqual([...refusedIds].sort());
    for (const row of apart) {
      const sent = events.find((e) => e.event_id === row.event_id);
      expect(JSON.parse(row.element)).toEqual(sent);
      expect(row).toMatchObject({
        org_id: org,
        agent_id: identity.agentId,
        sequence_number: String(SEQUENCE),
        class_uid: 1007,
        error_code: "469",
        error_type: "VIOLATED_CONSTRAINT",
      });
    }
    const logged = keptApartLines().slice(before);
    expect(logged.map((entry) => entry.event_id).sort()).toEqual([...refusedIds].sort());
    for (const entry of logged) {
      expect(entry.level).toBe(50);
      expect(entry).toMatchObject({
        agent_id: identity.agentId,
        org_id: org,
        sequence_number: SEQUENCE,
        class_uid: 1007,
        err_code: "469",
        err_type: "VIOLATED_CONSTRAINT",
      });
      const text = JSON.stringify(entry);
      expect(text).not.toContain(refused);
      expect(text).not.toContain("kept-apart-command-line");
      expect(text).not.toContain("C:/Probe");
    }
  });

  test("an element alone in its POST that a CHECK refuses is kept apart", async () => {
    const identity = await fresh();
    const refused = `refused-${globalThis.crypto.randomUUID()}.exe`;
    const events = launches(identity.agentId, 1, new Map([[0, refused]]));
    await withConstraint(`process_name != '${refused}'`, async () => {
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(200);
    });
    expect(await storedIds(identity.agentId)).toEqual([]);
    const apart = await keptApart(identity.agentId);
    expect(apart.map((r) => r.event_id)).toEqual([String(events[0]?.event_id)]);
    expect(apart[0]).toMatchObject({ error_code: "469", error_type: "VIOLATED_CONSTRAINT" });
    expect(JSON.parse(apart[0]?.element ?? "null")).toEqual(events[0]);
  });
});

describe("capture_ac_021 — an error outside the lists", () => {
  test("a refused element beside stored ones is kept apart", async () => {
    const identity = await fresh();
    const refused = `thrown-${globalThis.crypto.randomUUID()}.exe`;
    const events = launches(identity.agentId, 10, new Map([[3, refused]]));
    await withConstraint(`throwIf(process_name = '${refused}', 'refused') = 0`, async () => {
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(200);
    });
    expect(await storedIds(identity.agentId)).toHaveLength(9);
    const apart = await keptApart(identity.agentId);
    expect(apart.map((r) => r.event_id)).toEqual([String(events[3]?.event_id)]);
    expect(apart[0]?.error_code).toBe("395");
  });

  test("a refused element alone in its POST is answered 500", async () => {
    const identity = await fresh();
    const refused = `thrown-${globalThis.crypto.randomUUID()}.exe`;
    const events = launches(identity.agentId, 1, new Map([[0, refused]]));
    await withConstraint(`throwIf(process_name = '${refused}', 'refused') = 0`, async () => {
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(500);
    });
    expect(await storedIds(identity.agentId)).toEqual([]);
    expect(await keptApart(identity.agentId)).toEqual([]);
  });

  test("two refused elements in different halves end the isolation after three inserts", async () => {
    const identity = await fresh();
    const refused = `thrown-${globalThis.crypto.randomUUID()}.exe`;
    const events = launches(
      identity.agentId,
      10,
      new Map([
        [1, refused],
        [8, refused],
      ]),
    );
    await withConstraint(`throwIf(process_name = '${refused}', 'refused') = 0`, async () => {
      const before = await failedInserts();
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(500);
      expect((await failedInserts()) - before).toBe(3);
    });
    expect(await storedIds(identity.agentId)).toEqual([]);
    expect(await keptApart(identity.agentId)).toEqual([]);
  });

  test("every element refused ends the isolation of 1024 after three inserts", async () => {
    const identity = await fresh();
    const events = launches(identity.agentId, 1024);
    await withConstraint(
      `throwIf(agent_id = toUUID('${identity.agentId}'), 'refused') = 0`,
      async () => {
        const before = await failedInserts();
        const result = await post(identity, { events });
        expect(result.status, result.bodyText).toBe(500);
        expect((await failedInserts()) - before).toBe(3);
      },
    );
    expect(await storedIds(identity.agentId)).toEqual([]);
    expect(await keptApart(identity.agentId)).toEqual([]);
  });
});

describe("capture_ac_022 — ClickHouse's state", () => {
  test("TOO_MANY_PARTS answers 503 after one insert, nothing isolated", async () => {
    const identity = await fresh();
    // Parts in the day's partition, so that the setting below refuses the next insert.
    for (const i of [0, 1]) {
      const primed = await post(identity, { events: [launch(identity.agentId, i)] });
      expect(primed.status, primed.bodyText).toBe(200);
    }
    const events = launches(identity.agentId, 10);
    await admin.command({
      query: "ALTER TABLE cges_events MODIFY SETTING parts_to_throw_insert = 1",
    });
    try {
      const before = await failedInserts();
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(503);
      expect(result.retryAfter).toBe("5");
      expect((await failedInserts()) - before).toBe(1);
    } finally {
      await admin.command({
        query: "ALTER TABLE cges_events RESET SETTING parts_to_throw_insert",
      });
    }
    const stored = await storedIds(identity.agentId);
    for (const e of events) {
      expect(stored).not.toContain(String(e.event_id));
    }
    expect(await keptApart(identity.agentId)).toEqual([]);
  });
});

describe("capture_ac_023 — the bound", () => {
  test("100 refused elements are answered 500 after 128 inserts, nothing kept apart", async () => {
    const identity = await fresh();
    const events = launches(identity.agentId, 100);
    await withConstraint(`agent_id != toUUID('${identity.agentId}')`, async () => {
      const before = await failedInserts();
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(500);
      expect((await failedInserts()) - before).toBe(128);
    });
    expect(await storedIds(identity.agentId)).toEqual([]);
    expect(await keptApart(identity.agentId)).toEqual([]);
  });
});

describe("capture_ac_024 — the retention", () => {
  // SPEC-021 §Data contracts §4 amends it by scope: a class 1007 kept longer than 365 days is
  // the one rule in which they differ (cmdline_ac_010); the suite's periods are the defaults.
  test("cges_quarantine's time-to-live is cges_events', with class 1007 kept 365 days or less", async () => {
    expect(config.INGEST_RETENTION_PROCESS_DAYS).toBeLessThanOrEqual(365);
    const ttl = async (table: string) => {
      const rs = await admin.query({
        query: `SHOW CREATE TABLE ${table}`,
        format: "TabSeparatedRaw",
      });
      // The table's own, on a line of its own; a column's follows the column (SPEC-021).
      const lines = (await rs.text()).split(String.fromCharCode(10));
      const ttl = lines.find((line) => line.startsWith("TTL "));
      expect(ttl, `${table} has a time-to-live`).toBeDefined();
      return ttl;
    };
    expect(await ttl("cges_quarantine")).toBe(await ttl("cges_events"));
  });
});
