import type { ClickHouseClient } from "@clickhouse/client";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { issueToken } from "./helpers/db.js";
import {
  type AgentIdentity,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./helpers/test-client.js";
import {
  bootstrapChDatabase,
  createChDatabase,
  dropChDatabase,
  withChClient,
} from "./helpers/throwaway.js";

// responseingest_ac_005 — SPEC-037 §Data contracts §5 (ADR-0011 Amendment 2026-12-25): a Launch's
// `process.cg_kernel_created_time`, the creation time the kernel records, is stored to the
// nanosecond in `cges_events.process_kernel_created_time`, beside the event's own time, which does
// not change; a Launch without it, which an older agent sent, stores NULL, and so does a Terminate.
// It has `created_time`'s form, and an element with any other refuses the POST whole, as the other
// times do (SPEC-017 capture_ac_014). The column is added to a table created without it.

const THROWAWAY_DB = "responseingest_ac_005";
const COLUMN = "process_kernel_created_time";

let config: Config;
let server: IngestServer;

beforeAll(async () => {
  config = inject("ingestConfig");
  server = await startIngest(config);
  await createChDatabase(config, THROWAWAY_DB);
});

afterAll(async () => {
  await server?.close();
  await dropChDatabase(config, THROWAWAY_DB);
});

/** The event's own time, and 123 456 ns before it the time the kernel recorded. */
const EVENT_NS = 1_798_192_800_123_580_245n;
const KERNEL_NS = 1_798_192_800_123_456_789n;

function element(agentId: string, process: Record<string, unknown> = {}, activityId = 1) {
  return {
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: activityId,
    time: EVENT_NS.toString(),
    process: {
      pid: 4321,
      uid: `${agentId}:4321:${EVENT_NS}`,
      name: "probe.exe",
      created_time: EVENT_NS.toString(),
      parent_pid: 4,
      command_line: "",
      subject_user_sid: "",
      image_file_name: "C:\\Probe\\probe.exe",
      ...process,
    },
  };
}

async function post(identity: AgentIdentity, events: Record<string, unknown>[]) {
  return postHeartbeat(server.heartbeatUrl, {
    caCertPem: server.caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity, { events }),
  });
}

interface TimesRow {
  created: string | null;
  kernel: string | null;
}

/** The two creation times of an event of `database`, as ClickHouse prints them. */
async function times(database: string, eventId: string): Promise<TimesRow | undefined> {
  return withChClient(config, database, async (ch) => {
    const rs = await ch.query({
      query: `SELECT toString(process_created_time) AS created, toString(${COLUMN}) AS kernel
                FROM cges_events FINAL WHERE event_id = {id:UUID}`,
      query_params: { id: eventId },
      format: "JSONEachRow",
    });
    return (await rs.json<TimesRow>())[0];
  });
}

describe("responseingest_ac_005 — the kernel's creation time", () => {
  test("a Launch's is stored to the nanosecond, and its created_time as before", async () => {
    const identity = await enroll(server.enrollUrl, await issueToken(config));
    const launch = element(identity.agentId, { cg_kernel_created_time: KERNEL_NS.toString() });
    const result = await post(identity, [launch]);
    expect(result.status, result.bodyText).toBe(200);
    expect(await times(config.INGEST_CH_DB, launch.event_id)).toEqual({
      created: "2026-12-25 10:00:00.123580245",
      kernel: "2026-12-25 10:00:00.123456789",
    });
  });

  test("a Launch without it stores NULL, and so does a Terminate", async () => {
    const identity = await enroll(server.enrollUrl, await issueToken(config));
    const launch = element(identity.agentId);
    const terminate = element(identity.agentId, { exit_code: 0 }, 2);
    const result = await post(identity, [launch, terminate]);
    expect(result.status, result.bodyText).toBe(200);
    for (const { event_id } of [launch, terminate]) {
      expect(await times(config.INGEST_CH_DB, event_id)).toEqual({
        created: "2026-12-25 10:00:00.123580245",
        kernel: null,
      });
    }
  });

  test.each<[string, unknown]>([
    ["an ISO 8601 time", "2026-12-25T10:00:00.123Z"],
    ["a leading 0", "01798192800123456789"],
    ["twenty digits", "17981928001234567890"],
    ["2^63", (2n ** 63n).toString()],
    ["an empty string", ""],
    ["a number", 1798192800],
    ["null", null],
  ])("one of another form (%s) refuses the POST", async (_name, value) => {
    const identity = await enroll(server.enrollUrl, await issueToken(config));
    const result = await post(identity, [
      element(identity.agentId, { cg_kernel_created_time: value }),
    ]);
    expect(result.status, result.bodyText).toBe(400);
  });

  test("the bootstrap adds the column to a new table and to one without it, and again changes nothing", async () => {
    const column = async (database: string) =>
      withChClient(config, config.INGEST_CH_DB, async (ch: ClickHouseClient) => {
        const rs = await ch.query({
          query: `SELECT type, default_kind FROM system.columns
                   WHERE database = {db:String} AND table = 'cges_events' AND name = {name:String}`,
          query_params: { db: database, name: COLUMN },
          format: "JSONEachRow",
        });
        return rs.json<{ type: string; default_kind: string }>();
      });
    const expected = [{ type: "Nullable(DateTime64(9, 'UTC'))", default_kind: "" }];
    // The shared database: bootstrapped once by global-setup.
    expect(await column(config.INGEST_CH_DB)).toEqual(expected);
    await bootstrapChDatabase(config, THROWAWAY_DB);
    expect(await column(THROWAWAY_DB)).toEqual(expected);

    // A table as every deployment before SPEC-037 has it, with a row written then.
    const eventId = globalThis.crypto.randomUUID();
    await withChClient(config, THROWAWAY_DB, async (ch) => {
      await ch.command({ query: `ALTER TABLE cges_events DROP COLUMN ${COLUMN}` });
      await ch.insert({
        table: "cges_events",
        format: "JSONEachRow",
        values: [
          {
            agent_id: globalThis.crypto.randomUUID(),
            event_id: eventId,
            class_uid: 1007,
            activity_id: 1,
            process_pid: 4321,
            process_uid: "",
            process_name: "probe.exe",
            process_created_time: "2026-12-25 10:00:00.123580245",
            time: "2026-12-25 10:00:00.123580245",
          },
        ],
      });
    });
    expect(await column(THROWAWAY_DB)).toEqual([]);
    await bootstrapChDatabase(config, THROWAWAY_DB);
    expect(await column(THROWAWAY_DB)).toEqual(expected);
    expect(await times(THROWAWAY_DB, eventId)).toEqual({
      created: "2026-12-25 10:00:00.123580245",
      kernel: null,
    });

    const create = () =>
      withChClient(config, THROWAWAY_DB, async (ch) => {
        const rs = await ch.query({
          query: "SHOW CREATE TABLE cges_events",
          format: "TabSeparatedRaw",
        });
        return rs.text();
      });
    const before = await create();
    await bootstrapChDatabase(config, THROWAWAY_DB);
    expect(await create()).toBe(before);
  });
});
