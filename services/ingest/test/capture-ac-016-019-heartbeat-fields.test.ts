import { createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { getHeartbeats, issueToken } from "./helpers/db.js";
import {
  type AgentIdentity,
  type EnvelopeOptions,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./helpers/test-client.js";

// SPEC-017 capture_ac_016 to 019 — the Amendment 2026-12-08 (debts #32 and #114): the
// heartbeat's own fields, its text and the spread of its times at ingest. A malformed inner
// `sent_at`, `sequence_number` or `uptime_seconds`, or a lone surrogate in any string, refuses
// the POST whole with 400; the edges pass; U+0000 in the agent block is written as U+FFFD in
// the agent's row; a POST whose events fall on more than 100 days is stored whole.

let config: Config;
let server: IngestServer;

beforeAll(async () => {
  config = inject("ingestConfig");
  server = await startIngest(config);
});

afterAll(async () => {
  await server?.close();
});

const LONE = String.fromCharCode(0xd800);
const NUL = String.fromCharCode(0);
const REPLACEMENT = String.fromCharCode(0xfffd);
const DAY_NS = 86_400_000_000_000n;
const TWO_53 = 2 ** 53;

/** An inner `sent_at` of the agent's form, and the uptime that puts the start at 1900. */
const SENT = "2026-12-08T10:00:00.000Z";
const UPTIME_BOUND = (Date.parse(SENT) - Date.parse("1900-01-01T00:00:00.000Z")) / 1000;

/** A minute before now, in Unix nanoseconds. */
function recentNs(): bigint {
  return BigInt(Date.now() - 60_000) * 1_000_000n;
}

type Element = Record<string, unknown>;

function launch(agentId: string, time: string, name = "probe.exe"): Element {
  return {
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: 1,
    time,
    process: {
      pid: 4321,
      uid: `${agentId}:4321:${time}`,
      name,
      created_time: time,
      parent_pid: 4,
      command_line: "",
      subject_user_sid: "",
      image_file_name: "C:/Probe/probe.exe",
    },
  };
}

async function fresh(): Promise<AgentIdentity> {
  return enroll(server.enrollUrl, await issueToken(config));
}

async function post(identity: AgentIdentity, opts: EnvelopeOptions) {
  return postHeartbeat(server.heartbeatUrl, {
    caCertPem: server.caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity, opts),
  });
}

interface AgentRowText {
  hostname: string | null;
  platform: string | null;
  agent_version: string | null;
  last_seen: Date | null;
}

async function agentRow(agentId: string): Promise<AgentRowText> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<AgentRowText>(
      "SELECT hostname, platform, agent_version, last_seen FROM agents WHERE agent_id = $1",
      [agentId],
    );
    const row = r.rows[0];
    if (row === undefined) {
      throw new Error(`no agent row for ${agentId}`);
    }
    return row;
  } finally {
    await pool.end();
  }
}

async function chRows<T>(query: string, agentId: string): Promise<T[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({ query, query_params: { id: agentId }, format: "JSONEachRow" });
    return await rs.json<T>();
  } finally {
    await ch.close();
  }
}

/** The heartbeat stored for the agent, its inner fields as text. */
async function storedHeartbeat(agentId: string) {
  return chRows<{ inner_sent_at: string; sequence_number: string; uptime_seconds: string }>(
    `SELECT toString(inner_sent_at) AS inner_sent_at,
            toString(sequence_number) AS sequence_number,
            toString(uptime_seconds) AS uptime_seconds
       FROM heartbeats WHERE agent_id = toUUID({id:String})`,
    agentId,
  );
}

/** The agent's events, one row per event. */
async function storedEvents(agentId: string) {
  return chRows<{ event_id: string; process_name: string }>(
    `SELECT toString(event_id) AS event_id, process_name
       FROM cges_events FINAL WHERE agent_id = toUUID({id:String})`,
    agentId,
  );
}

/**
 * The POST is refused whole: 400, no heartbeat, no element, the agent's row as it was, and
 * no nonce spent, which a well-formed POST under the same nonce then shows (item 1's checks
 * are structural, before the nonce).
 */
async function expectRefused(identity: AgentIdentity, opts: EnvelopeOptions) {
  const before = await agentRow(identity.agentId);
  const nonce = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString(
    "base64url",
  );
  const result = await post(identity, { ...opts, nonceB64url: nonce });
  expect(result.status, result.bodyText).toBe(400);
  expect(JSON.parse(result.bodyText)).toEqual({ error: "invalid_request" });
  expect(await getHeartbeats(config, identity.agentId)).toEqual([]);
  expect(await storedEvents(identity.agentId)).toEqual([]);
  expect(await agentRow(identity.agentId)).toEqual(before);
  expect(before.last_seen).toBeNull();
  const same = await post(identity, { nonceB64url: nonce });
  expect(same.status, same.bodyText).toBe(200);
}

const MALFORMED: [string, Record<string, unknown>][] = [
  ["an inner sent_at of x", { sent_at: "x" }],
  ["an inner sent_at in month 13", { sent_at: "2026-13-01T00:00:00.000Z" }],
  ["an inner sent_at of 30 February", { sent_at: "2026-02-30T00:00:00.000Z" }],
  ["an inner sent_at at hour 24", { sent_at: "2026-12-08T24:00:00.000Z" }],
  ["an inner sent_at without milliseconds", { sent_at: "2026-12-08T10:00:00Z" }],
  ["an inner sent_at with an offset", { sent_at: "2026-12-08T10:00:00.000+02:00" }],
  ["an inner sent_at in 1899", { sent_at: "1899-12-31T23:59:59.999Z" }],
  ["an inner sent_at in 2300", { sent_at: "2300-01-01T00:00:00.000Z" }],
  ["an inner sent_at in the year 10000", { sent_at: "+010000-01-01T00:00:00.000Z" }],
  ["an inner sequence_number of 2^53", { sequence_number: TWO_53 }],
  ["an inner sequence_number of 1e21", { sequence_number: 1e21 }],
  [
    "an inner uptime_seconds one second past its bound",
    { sent_at: SENT, uptime_seconds: UPTIME_BOUND + 1 },
  ],
  ["an inner uptime_seconds of 1e21", { uptime_seconds: 1e21 }],
];

describe("capture_ac_016 — the heartbeat's fields", () => {
  test.each(MALFORMED)("a POST with %s is refused whole", async (_name, body) => {
    const identity = await fresh();
    await expectRefused(identity, {
      events: [launch(identity.agentId, recentNs().toString())],
      body,
    });
  });
});

describe("capture_ac_017 — the edges pass", () => {
  test.each<[string, Record<string, unknown>, Record<string, string>]>([
    [
      "an inner sent_at of 1900-01-01",
      { sent_at: "1900-01-01T00:00:00.000Z" },
      { inner_sent_at: "1900-01-01 00:00:00.000" },
    ],
    [
      "an inner sent_at of 2299-12-31, its last millisecond",
      { sent_at: "2299-12-31T23:59:59.999Z" },
      { inner_sent_at: "2299-12-31 23:59:59.999" },
    ],
    [
      "an inner sequence_number of 2^53 - 1",
      { sequence_number: TWO_53 - 1 },
      { sequence_number: "9007199254740991" },
    ],
    [
      "an inner uptime_seconds at its bound",
      { sent_at: SENT, uptime_seconds: UPTIME_BOUND },
      { inner_sent_at: "2026-12-08 10:00:00.000", uptime_seconds: String(UPTIME_BOUND) },
    ],
  ])("a POST with %s is stored as sent", async (_name, body, stored) => {
    const identity = await fresh();
    const result = await post(identity, { body });
    expect(result.status, result.bodyText).toBe(200);
    const rows = await storedHeartbeat(identity.agentId);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject(stored);
    expect((await agentRow(identity.agentId)).last_seen).not.toBeNull();
  });
});

describe("capture_ac_018 — text", () => {
  test("a lone surrogate in an element's process.name is refused whole", async () => {
    const identity = await fresh();
    await expectRefused(identity, {
      events: [
        launch(identity.agentId, recentNs().toString()),
        launch(identity.agentId, recentNs().toString(), `p${LONE}.exe`),
      ],
    });
  });

  test("a lone surrogate in the agent block's agent_hostname is refused whole", async () => {
    const identity = await fresh();
    await expectRefused(identity, {
      events: [launch(identity.agentId, recentNs().toString())],
      hostname: `PC${LONE}`,
    });
  });

  test("U+0000 in the agent block is written as U+FFFD in the agent's row", async () => {
    const identity = await fresh();
    const result = await post(identity, {
      hostname: `PC${NUL}X`,
      agent: { agent_platform: `win${NUL}dows`, agent_version: `0.1${NUL}.0` },
    });
    expect(result.status, result.bodyText).toBe(200);
    const row = await agentRow(identity.agentId);
    expect(row.last_seen).not.toBeNull();
    expect(row.hostname).toBe(`PC${REPLACEMENT}X`);
    expect(row.platform).toBe(`win${REPLACEMENT}dows`);
    expect(row.agent_version).toBe(`0.1${REPLACEMENT}.0`);
  });

  test("U+0000 in an element's process.name is stored as sent", async () => {
    const identity = await fresh();
    const element = launch(identity.agentId, recentNs().toString(), `p${NUL}.exe`);
    const result = await post(identity, { events: [element] });
    expect(result.status, result.bodyText).toBe(200);
    expect(await storedEvents(identity.agentId)).toEqual([
      { event_id: element.event_id, process_name: `p${NUL}.exe` },
    ]);
  });
});

describe("capture_ac_019 — the spread", () => {
  test.each([101, 201])(
    "a POST whose %i elements fall on as many days is stored whole",
    async (days) => {
      const identity = await fresh();
      const now = recentNs();
      const events = Array.from({ length: days }, (_, d) =>
        launch(identity.agentId, (now - BigInt(d) * DAY_NS).toString()),
      );
      const result = await post(identity, { events });
      expect(result.status, result.bodyText).toBe(200);
      const stored = await storedEvents(identity.agentId);
      expect(stored.map((r) => r.event_id).sort()).toEqual(
        events.map((e) => String(e.event_id)).sort(),
      );
    },
  );
});
