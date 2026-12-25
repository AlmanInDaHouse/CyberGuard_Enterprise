import { type ClickHouseClient, createClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { pino } from "pino";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { createClickHouseReader } from "../src/services.js";
import { buildTestApp } from "./helpers/db.js";
import { closedPort, explorerApp } from "./helpers/explorer.js";
import {
  KERNEL_TIME,
  type LaunchSeed,
  type OrderObject,
  type Principal,
  ordersOf,
  seedAgent,
  seedLaunch,
  seedOrder,
  signedIn,
  submit,
} from "./helpers/response.js";

// responseapi_ac_004 — SPEC-037 §Operational §2 and §Data contracts §5, §7 and §8: the end of a
// process is ordered by the event of its start. The command holds the pid, the kernel's creation
// time, to the nanosecond, and the image the event was stored with, and goes to the event's agent.
// Each `409` code has its case, and an event of another org's is a `404`.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-004-${PREFIX}`;
const IMAGE = "C:\\Users\\Íñigo Peña\\実験\\ñandú 🦤.exe";
/** The largest command, its JSON in UTF-8 (§Data contracts §1). */
const MAX_COMMAND_BYTES = 40 * 1024;

let config: Config;
let pool: pg.Pool;
let app: FastifyInstance;
let close: () => Promise<void>;
let keyId = "";
let analyst: Principal;
let agent = "";

const kill = (eventId: string, over: FastifyInstance = app) =>
  submit(config, over, analyst, "kill", { event_id: eventId });

/** A start on the test's agent, or on `agentId`. */
const launch = (seed: Partial<LaunchSeed> = {}) =>
  seedLaunch(config, { orgId: ORG, agentId: agent, ...seed });

/** An agent of the test's org that takes orders. */
const ready = () => seedAgent(pool, { orgId: ORG, keyId });

const jsonBytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value), "utf8");

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
  keyId = (await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE)).id;
  analyst = await signedIn(config, ORG);
  agent = await ready();
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("responseapi_ac_004 — what is ordered", () => {
  test("201 with the order; its command holds the event's pid, kernel creation time and image", async () => {
    const agentId = await seedAgent(pool, { orgId: ORG, keyId, hostname: "PE-07" });
    const eventId = await launch({ agentId, pid: 4_294_967_295, image: IMAGE });
    const res = await kill(eventId);
    expect(res.statusCode, res.body).toBe(201);
    expect(res.headers["cache-control"]).toBe("no-store");
    const order = res.json() as OrderObject;
    expect(order).toMatchObject({
      agent_id: agentId,
      hostname: "PE-07",
      action: "kill",
      target: { event_id: eventId, pid: 4_294_967_295, image_path: IMAGE },
      state: "pending",
    });
    const [stored, ...others] = await ordersOf(pool, agentId);
    expect(others).toEqual([]);
    expect(stored).toMatchObject({
      command_id: order.command_id,
      action: "kill",
      event_id: eventId,
    });
    // Not the nearest number JavaScript holds, …6700.
    expect(stored?.command.params).toEqual({
      pid: 4_294_967_295,
      created_time: KERNEL_TIME,
      image_path: IMAGE,
    });
    const audit = await pool.query<Record<string, unknown>>(
      "SELECT action, outcome, user_id, detail FROM audit_log WHERE target_id = $1",
      [agentId],
    );
    expect(audit.rows).toEqual([
      {
        action: "response.kill",
        outcome: "ok",
        user_id: analyst.userId,
        detail: { command_id: order.command_id, event_id: eventId },
      },
    ]);
  });

  test("a share's image is one too, and an event id is read in either case", async () => {
    const image = "\\\\files\\tools\\probe.exe";
    const eventId = await launch({ image });
    const res = await kill(eventId.toUpperCase());
    expect(res.statusCode, res.body).toBe(201);
    expect((res.json() as OrderObject).target).toEqual({
      event_id: eventId,
      pid: 4312,
      image_path: image,
    });
  });

  test("as the bundle's ClickHouse user, read-only and under its row policy", async () => {
    // As deploy/docker/clickhouse/initdb/10-users.sh makes `cg_api`.
    const admin: ClickHouseClient = createClient({
      url: config.API_CH_URL,
      username: config.API_CH_USER,
      password: config.API_CH_PASSWORD,
      database: config.API_CH_DB,
    });
    const table = `${config.API_CH_DB}.cges_events`;
    const user = `t_cg_api_kill_${PREFIX}`;
    const password = `pw-${globalThis.crypto.randomUUID()}`;
    const everyRow = `t_every_row_kill_${PREFIX}`;
    try {
      for (const query of [
        `CREATE USER ${user} IDENTIFIED WITH plaintext_password BY '${password}'
           DEFAULT DATABASE ${config.API_CH_DB} SETTINGS readonly = 2`,
        `GRANT SELECT ON ${table} TO ${user}`,
        `CREATE ROW POLICY ${user} ON ${table} FOR SELECT USING class_uid IN (1007, 4001, 3002)
           TO ${user}`,
        `CREATE ROW POLICY ${everyRow} ON ${table} FOR SELECT USING 1 TO ${config.API_CH_USER}`,
      ]) {
        await admin.command({ query });
      }
      const asUser = await explorerApp(config, {
        over: {
          ch: createClickHouseReader(
            { ...config, API_CH_USER: user, API_CH_PASSWORD: password },
            pino({ level: "silent" }),
          ),
        },
      });
      try {
        const res = await kill(await launch({ image: IMAGE }), asUser.app);
        expect(res.statusCode, res.body).toBe(201);
        expect((res.json() as OrderObject).target?.image_path).toBe(IMAGE);
      } finally {
        await asUser.close();
      }
    } finally {
      for (const query of [
        `DROP ROW POLICY IF EXISTS ${user} ON ${table}`,
        `DROP ROW POLICY IF EXISTS ${everyRow} ON ${table}`,
        `DROP USER IF EXISTS ${user}`,
      ]) {
        await admin.command({ query });
      }
      await admin.close();
    }
  });
});

describe("responseapi_ac_004 — what is refused", () => {
  /** The order is refused with `error`, and the event's agent has none. */
  async function refused(eventId: string, status: number, error: string, agentId: string) {
    const before = (await ordersOf(pool, agentId)).length;
    const res = await kill(eventId);
    expect(res.statusCode, res.body).toBe(status);
    expect(res.json()).toEqual({ error });
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(await ordersOf(pool, agentId)).toHaveLength(before);
  }

  test("an event of another org's, or no event, is a 404", async () => {
    const org = `${ORG}-other`;
    const agentId = await seedAgent(pool, { orgId: org, keyId });
    await refused(await seedLaunch(config, { orgId: org, agentId }), 404, "not_found", agentId);
    await refused(globalThis.crypto.randomUUID(), 404, "not_found", agent);
  });

  test("an id that two agents' events carry names neither: 404", async () => {
    const other = await ready();
    const eventId = await launch({ time: "2026-12-25 10:00:00.000000000" });
    await launch({ eventId, agentId: other, time: "2026-12-25 10:00:01.000000000" });
    await refused(eventId, 404, "not_found", agent);
    await refused(eventId, 404, "not_found", other);
  });

  test("not_a_launch: the end of a process, a connection and a logon", async () => {
    await refused(await launch({ activityId: 2 }), 409, "not_a_launch", agent);
    await refused(await launch({ classUid: 4001 }), 409, "not_a_launch", agent);
    await refused(await launch({ classUid: 3002 }), 409, "not_a_launch", agent);
  });

  test("no_kernel_time: a start an older agent sent", async () => {
    await refused(await launch({ kernelTime: null }), 409, "no_kernel_time", agent);
  });

  test.each([
    ["a device path", "\\Device\\HarddiskVolume3\\Probe\\probe.exe"],
    ["an NT path", "\\??\\C:\\Probe\\probe.exe"],
    ["a name with no path", "MemCompression"],
    ["no image", ""],
    ["one Postgres cannot hold", `C:\\Probe\\pro${String.fromCharCode(0)}be.exe`],
  ])("no_win32_path: %s", async (_name, image) => {
    await refused(await launch({ image }), 409, "no_win32_path", agent);
  });

  test("path_too_long: an image whose command would pass 40 KiB; at 40 KiB it is ordered", async () => {
    const agentId = await ready();
    const pathOf = (letters: number) => `C:\\${"ñ".repeat(letters)}`;
    expect((await kill(await launch({ agentId, image: pathOf(1) }))).statusCode).toBe(201);
    const small = jsonBytes((await ordersOf(pool, agentId))[0]?.command);
    // `ñ` is two bytes; a filler of one makes the size exact.
    const room = MAX_COMMAND_BYTES - small;
    const exact = `${pathOf(1 + Math.floor(room / 2))}${"a".repeat(room % 2)}`;
    expect((await kill(await launch({ agentId, image: exact }))).statusCode).toBe(201);
    expect(jsonBytes((await ordersOf(pool, agentId))[1]?.command)).toBe(MAX_COMMAND_BYTES);
    await refused(await launch({ agentId, image: `${exact}a` }), 409, "path_too_long", agentId);
  });

  test("the agent's codes, as an isolation's; an agent the org does not have is a 404", async () => {
    const cases: [string, number, string][] = [
      [await seedAgent(pool, { orgId: ORG, keyId, revoked: true }), 409, "agent_revoked"],
      [await seedAgent(pool, { orgId: ORG }), 409, "no_channel"],
      [await seedAgent(pool, { orgId: ORG, keyId: null }), 409, "no_key"],
      [await seedAgent(pool, { orgId: ORG, keyId: `sha256:${"ef".repeat(32)}` }), 409, "other_key"],
      [globalThis.crypto.randomUUID(), 404, "not_found"],
    ];
    const full = await ready();
    for (let i = 1; i <= 16; i++) {
      await seedOrder(config, { orgId: ORG, agentId: full, sequence: i });
    }
    cases.push([full, 409, "too_many_pending"]);
    for (const [agentId, status, error] of cases) {
      await refused(await launch({ agentId }), status, error, agentId);
    }
  });

  test("with ClickHouse down it is a 503 with no order; an isolation needs no ClickHouse", async () => {
    const eventId = await launch();
    const before = (await ordersOf(pool, agent)).length;
    const down = await explorerApp(config, {
      over: {
        ch: createClickHouseReader(
          { ...config, API_CH_URL: `http://127.0.0.1:${await closedPort()}` },
          pino({ level: "silent" }),
        ),
      },
    });
    try {
      const res = await kill(eventId, down.app);
      expect(res.statusCode, res.body).toBe(503);
      expect(res.json()).toEqual({ error: "unavailable" });
      expect(await ordersOf(pool, agent)).toHaveLength(before);
      const isolated = await submit(config, down.app, analyst, "isolate", { agent_ids: [agent] });
      expect(isolated.statusCode, isolated.body).toBe(200);
    } finally {
      await down.close();
    }
  });
});
