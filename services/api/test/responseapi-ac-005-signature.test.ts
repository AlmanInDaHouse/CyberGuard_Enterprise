import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { commandKeyLines } from "../src/cli/command-key.js";
import type { Config } from "../src/config.js";
import { type Order, signCommand } from "../src/response/command.js";
import { ensureCommandKey } from "../src/response/key.js";
import { sealValue } from "../src/sealed.js";
import { buildTestApp } from "./helpers/db.js";
import { explorerApp } from "./helpers/explorer.js";
import {
  type OrderObject,
  type Principal,
  type StoredOrder,
  type Submission,
  ordersOf,
  seedAgent,
  seedLaunch,
  signedIn,
  submit,
  throwawayDatabase,
} from "./helpers/response.js";
import { commandSealingKey } from "./helpers/sealed.js";
import { allowAudit, auditFor, refuseAudit } from "./helpers/triage.js";

// responseapi_ac_005 — SPEC-037 §Data contracts §1 and §Operational §2: a command is signed over
// its JCS form with the key `command-key.js` prints, and stored whole with its row and its audit
// row; when the audit row cannot be written there is no order. The known answer is the agent's own
// fixture, a copy of agent/cg-agent/tests/fixtures/response-command.json, whose command
// response_ac_001 accepts: the api, with that key stored as its own, signs the same bytes.

const canonicalize = createRequire(import.meta.url)("canonicalize") as (value: unknown) => string;

interface Fixture {
  seed_hex: string;
  public_key: string;
  key_id: string;
  input: Order & { command_version: string };
  command: Record<string, unknown>;
}

const FIXTURE = JSON.parse(
  readFileSync(new URL("./fixtures/response-command.json", import.meta.url), "utf8"),
) as Fixture;
/** An Ed25519 private key's PKCS#8 is this and its 32-byte seed (RFC 8410 §7). */
const PKCS8_PREFIX = "302e020100300506032b657004220420";

describe("responseapi_ac_005 — the known answer", () => {
  let config: Config;
  let url: string;
  let drop: () => Promise<void>;
  let pool: pg.Pool;

  beforeAll(async () => {
    config = inject("apiConfig");
    ({ url, drop } = await throwawayDatabase(config, "responseapi_ac_005"));
    pool = new pg.Pool({ connectionString: url });
    const pkcs8 = Buffer.from(PKCS8_PREFIX + FIXTURE.seed_hex, "hex").toString("base64");
    await pool.query("INSERT INTO command_key (id, private_key, public_key) VALUES (1, $1, $2)", [
      sealValue(await commandSealingKey(config), pkcs8),
      Buffer.from(FIXTURE.public_key, "base64url"),
    ]);
  });
  afterAll(async () => {
    await pool?.end();
    await drop?.();
  });

  test("the api signs the agent's fixture byte for byte, with the key its command prints", async () => {
    const key = await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE);
    expect(await commandKeyLines(url)).toBe(`${FIXTURE.public_key}\n${FIXTURE.key_id}\n`);
    const { command_version: _version, ...order } = FIXTURE.input;
    const command = await signCommand(key, order);
    expect(command).toEqual(FIXTURE.command);
    // Exactly §Data contracts §1's eleven members, in its order.
    expect(JSON.stringify(command)).toBe(JSON.stringify(FIXTURE.command));
  });

  test("a member of the order that is none of the command's is neither signed nor sent", async () => {
    const key = await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE);
    const { command_version: _version, ...order } = FIXTURE.input;
    const wider = { ...order, reason: "a person's words", ordered_by: "someone" };
    expect(await signCommand(key, wider)).toEqual(FIXTURE.command);
  });
});

describe("responseapi_ac_005 — an order's command and its record", () => {
  const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
  const ORG = `responseapi-005-${PREFIX}`;
  let config: Config;
  let pool: pg.Pool;
  let app: FastifyInstance;
  let close: () => Promise<void>;
  let analyst: Principal;
  let keyId = "";
  /** The public key as `command-key.js` prints it. */
  let printed = "";

  beforeAll(async () => {
    config = inject("apiConfig");
    pool = new pg.Pool({ connectionString: config.API_PG_URL });
    ({ app, close } = await buildTestApp(config));
    [printed = "", keyId = ""] = (await commandKeyLines(config.API_PG_URL))?.split("\n") ?? [];
    analyst = await signedIn(config, ORG);
  });
  afterAll(async () => {
    await close?.();
    await pool?.end();
  });

  /** Whether the stored command verifies under the printed key, as the agent checks it. */
  async function verifies(command: Record<string, unknown>): Promise<boolean> {
    const { signature, ...unsigned } = command;
    const key = await globalThis.crypto.subtle.importKey(
      "raw",
      Buffer.from(printed, "base64url"),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      Buffer.from(String(signature), "base64url"),
      new TextEncoder().encode(canonicalize(unsigned)),
    );
  }

  /** An order of each act on one agent, the answers' objects and the rows. */
  async function orderEach(): Promise<{ agent: string; made: OrderObject[]; rows: StoredOrder[] }> {
    const agent = await seedAgent(pool, { orgId: ORG, keyId });
    const eventId = await seedLaunch(config, { orgId: ORG, agentId: agent, image: "C:\\ñ.exe" });
    const made: OrderObject[] = [];
    for (const act of ["isolate", "release"] as const) {
      const res = await submit(config, app, analyst, act, { agent_ids: [agent] });
      made.push((res.json() as Submission).items[0]?.order as OrderObject);
    }
    made.push((await submit(config, app, analyst, "kill", { event_id: eventId })).json());
    return { agent, made, rows: await ordersOf(pool, agent) };
  }

  test("each act's command verifies under the printed key, and no changed one does", async () => {
    const { rows } = await orderEach();
    expect(rows.map((row) => row.action)).toEqual(["isolate", "release", "kill"]);
    for (const { command } of rows) {
      expect(await verifies(command)).toBe(true);
      expect(await verifies({ ...command, agent_id: globalThis.crypto.randomUUID() })).toBe(false);
      expect(await verifies({ ...command, action: "release_all" })).toBe(false);
    }
  });

  test("it has §1's members, the row's values, a UUIDv7 and a life of 15 minutes from the api's present", async () => {
    const started = Date.now();
    const { agent, made, rows } = await orderEach();
    for (const [i, row] of rows.entries()) {
      const { command } = row;
      expect(Object.keys(command).sort()).toEqual([
        "action",
        "agent_id",
        "command_id",
        "command_version",
        "expires_at",
        "issued_at",
        "key_id",
        "org_id",
        "params",
        "sequence",
        "signature",
      ]);
      expect(command).toMatchObject({
        command_version: "1",
        command_id: row.command_id,
        org_id: ORG,
        agent_id: agent,
        sequence: i + 1,
        action: row.action,
        issued_at: row.issued_at.toISOString(),
        expires_at: row.expires_at.toISOString(),
        key_id: keyId,
      });
      if (row.action !== "kill") expect(command.params).toEqual({});
      expect(command.signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
      expect(row.command_id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-/);
      expect(row.expires_at.getTime() - row.issued_at.getTime()).toBe(15 * 60 * 1000);
      expect(row.issued_at.getTime()).toBeGreaterThanOrEqual(started);
      expect(row.issued_at.getTime()).toBeLessThanOrEqual(Date.now());
      expect(row.ordered_by).toBe(analyst.userId);
      // What was answered is that order.
      expect(made[i]).toMatchObject({
        command_id: row.command_id,
        issued_at: command.issued_at,
        expires_at: command.expires_at,
      });
      // No name of a person reaches the agent.
      expect(JSON.stringify(command)).not.toContain(analyst.userId);
      expect(JSON.stringify(command)).not.toContain(row.reason);
    }
  });

  test("one audit row per order, its target the agent, with no reason, path or pid", async () => {
    const { agent, rows } = await orderEach();
    expect((await auditFor(pool, agent)).map(({ occurred_at: _at, ...audit }) => audit)).toEqual(
      rows.map((row) => ({
        action: `response.${row.action}`,
        user_id: analyst.userId,
        outcome: "ok",
        detail: {
          command_id: row.command_id,
          ...(row.event_id === null ? {} : { event_id: row.event_id }),
        },
      })),
    );
  });

  test("no line of the log holds a reason, a path or the person's address, whatever the answer", async () => {
    const lines: string[] = [];
    const logged = await explorerApp(config, { lines, level: "trace" });
    const agent = await seedAgent(pool, { orgId: ORG, keyId });
    const [reason, image] = ["a reason no line holds", "C:\\Users\\secretary\\probe.exe"];
    const start = (seed: { image: string }) =>
      seedLaunch(config, { orgId: ORG, agentId: agent, ...seed });
    try {
      const send = (body: Record<string, unknown>, act: "isolate" | "kill" = "kill") =>
        submit(config, logged.app, analyst, act, { reason, ...body });
      expect((await send({ agent_ids: [agent] }, "isolate")).statusCode).toBe(200);
      expect((await send({ event_id: await start({ image }) })).statusCode).toBe(201);
      const device = await start({ image: "\\Device\\HarddiskVolume9\\secretary.exe" });
      expect((await send({ event_id: device })).statusCode).toBe(409);
      await refuseAudit(pool, { targetId: agent });
      expect((await send({ event_id: await start({ image }) })).statusCode).toBe(503);
    } finally {
      await allowAudit(pool, { targetId: agent });
      await logged.close();
    }
    const text = lines.join("");
    // The failure is logged, with its cause and nothing of the order.
    expect(text).toContain("store unavailable");
    for (const value of [reason, "secretary", analyst.email, "HarddiskVolume9"]) {
      expect(text, value).not.toContain(value);
    }
  });

  test("when the audit row cannot be written there is no order, of any act", async () => {
    const agent = await seedAgent(pool, { orgId: ORG, keyId });
    const other = await seedAgent(pool, { orgId: ORG, keyId });
    const eventId = await seedLaunch(config, { orgId: ORG, agentId: agent });
    await refuseAudit(pool, { targetId: agent });
    try {
      for (const [act, agent_ids, refused] of [
        ["isolate", [other, agent], [null, "unavailable"]],
        ["release", [agent], ["unavailable"]],
      ] as const) {
        const res = await submit(config, app, analyst, act, { agent_ids });
        expect(res.statusCode, res.body).toBe(200);
        expect((res.json() as Submission).items.map((item) => item.refused)).toEqual(refused);
      }
      const res = await submit(config, app, analyst, "kill", { event_id: eventId });
      expect(res.statusCode, res.body).toBe(503);
      expect(res.json()).toEqual({ error: "unavailable" });
    } finally {
      await allowAudit(pool, { targetId: agent });
    }
    expect(await ordersOf(pool, agent)).toEqual([]);
    // The host before it was ordered in a transaction of its own.
    expect(await ordersOf(pool, other)).toHaveLength(1);
    expect(await auditFor(pool, other)).toHaveLength(1);
  });
});
