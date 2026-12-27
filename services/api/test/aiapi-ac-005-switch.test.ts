import type { FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  EVALUATION,
  type FunctionSeed,
  RECIPIENT,
  endConfirmation,
  seedFunction,
  seedInstallation,
} from "./helpers/ai.js";
import { buildTestApp, freshCode } from "./helpers/db.js";
import { type Principal, request, signedIn } from "./helpers/response.js";

// triage_ac_005 and triage_ac_020 [A] (SPEC-039 §Operational §6 and §13; blocks CI): the admin's
// key. The switch is taken with a fresh code, from the form that names the sender's own address,
// model and data version, in a version whose AI has passed, with its audit row in the same
// transaction. Whatever is refused leaves no row in `switches`. Off needs no code, and is taken in
// any version.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const FORM = { on: true, ...RECIPIENT, form_version: 1, time_zone: "Europe/Madrid" };

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let redis: Redis;
let org = "";
let admin: Principal;
let orgs = 0;

const turn = (body: Record<string, unknown>, as = admin) =>
  request(app, as, "POST", "/v1/ai/triage/switch", body);
const turnOn = async (changed: Record<string, unknown> = {}, as = admin) =>
  turn({ ...FORM, totp_code: await freshCode(config, as.userId), ...changed }, as);

async function switches() {
  const r = await pool.query<Record<string, unknown>>(
    `SELECT turned_on, address, model, data_version, form_version, time_zone, user_id, created_at
       FROM ai.switches WHERE org_id = $1 ORDER BY switch_id`,
    [org],
  );
  return r.rows;
}

async function audit(action: string) {
  const r = await pool.query<Record<string, unknown>>(
    `SELECT outcome, user_id, target_id, detail, occurred_at FROM audit_log
      WHERE org_id = $1 AND action = $2 ORDER BY id`,
    [org, action],
  );
  return r.rows;
}

interface Status {
  on: boolean;
  confirm_again: boolean;
  passed: boolean;
  state: string;
  switched: { on: boolean; at: string; by: string | null } | null;
  model_is_the_evaluated: boolean | null;
}

async function status(as = admin): Promise<Status> {
  const res = await request(app, as, "GET", "/v1/ai");
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as Status;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  redis = new Redis(config.API_REDIS_URL);
  ({ app, close } = await buildTestApp(config));
});
beforeEach(async () => {
  orgs += 1;
  org = `aiapi-005-${RUN}-${orgs}`;
  admin = await signedIn(config, org, "admin");
  await seedFunction(pool);
  await seedInstallation(pool);
});
afterAll(async () => {
  await close?.();
  await redis?.quit();
  await pool?.end();
});

describe("triage_ac_005 — turning it on", () => {
  test("triage_ac_005 (on): the row has what the admin confirmed, and its audit row the model and the form's version, at the same time", async () => {
    expect(await status()).toMatchObject({ on: false, confirm_again: false, switched: null });
    const res = await turnOn();
    expect(res.statusCode, res.body).toBe(200);
    const [row, ...more] = await switches();
    expect(more).toEqual([]);
    expect(row).toEqual({
      turned_on: true,
      ...RECIPIENT,
      form_version: 1,
      time_zone: "Europe/Madrid",
      user_id: admin.userId,
      created_at: expect.any(Date),
    });
    const at = (row?.created_at as Date).toISOString();
    expect(res.json()).toEqual({ on: true, at });
    const rows = await audit("ai.switch.on");
    expect(rows).toEqual([
      {
        outcome: "ok",
        user_id: admin.userId,
        target_id: null,
        detail: {
          function: "triage",
          address: RECIPIENT.address,
          model: RECIPIENT.model,
          data_version: "1",
          form_version: "1",
          time_zone: "Europe/Madrid",
        },
        // `now()` is the transaction's: the two rows are of one.
        occurred_at: row?.created_at,
      },
    ]);
    expect(await status()).toMatchObject({
      on: true,
      confirm_again: false,
      switched: { on: true, at, by: admin.email },
    });
  });

  test("triage_ac_005 (another org): the switch of one org turns on no other", async () => {
    expect((await turnOn()).statusCode).toBe(200);
    const stranger = await signedIn(config, `${org}-other`, "admin");
    expect(await status(stranger)).toMatchObject({ on: false, switched: null });
  });

  test("triage_ac_005 (a confirmation that ended): another org's ends none here, and with the last switch off there is none to ask again", async () => {
    expect((await turnOn()).statusCode).toBe(200);
    const stranger = await signedIn(config, `${org}-other`, "admin");
    expect((await turnOn({}, stranger)).statusCode).toBe(200);
    await endConfirmation(pool, `${org}-other`);
    expect(await status(stranger)).toMatchObject({ on: false, confirm_again: true });
    expect(await status()).toMatchObject({ on: true, confirm_again: false });
    expect((await turn({ on: false }, stranger)).statusCode).toBe(200);
    expect(await status(stranger)).toMatchObject({ on: false, confirm_again: false });
  });

  test("triage_ac_005 (another model than the evaluated one): the switch is taken and the audit row has the model's name", async () => {
    await seedFunction(pool, { model: "model-b" });
    expect(await status()).toMatchObject({ model_is_the_evaluated: false });
    expect((await turnOn({ model: "model-b" })).statusCode).toBe(200);
    expect((await audit("ai.switch.on"))[0]?.detail).toMatchObject({ model: "model-b" });
    expect((await status()).on).toBe(true);
  });

  const others: [string, FunctionSeed][] = [
    ["address", { address: "https://other.invalid/v1/decide" }],
    ["model", { model: "model-b" }],
    ["data version", { data_version: 2 }],
  ];
  for (const [name, sender] of others) {
    test(`triage_ac_005 (the sender's ${name} changes): off until an admin confirms again, also when what they confirmed comes back`, async () => {
      expect((await turnOn()).statusCode).toBe(200);
      const off = { on: false, confirm_again: true };
      await seedFunction(pool, sender);
      expect(await status()).toMatchObject(off);
      await endConfirmation(pool, org);
      expect(await status()).toMatchObject(off);
      await seedFunction(pool);
      expect(await status()).toMatchObject(off);
      expect((await turnOn()).statusCode).toBe(200);
      expect(await status()).toMatchObject({ on: true, confirm_again: false });
    });

    test(`triage_ac_005 (a form that shows another ${name}): 409 changed, no row`, async () => {
      const key = name === "data version" ? "data_version" : name;
      const shown = (sender as Record<string, unknown>)[key];
      const res = await turnOn({ [key]: shown });
      expect(res.statusCode).toBe(409);
      expect(res.json()).toEqual({ error: "changed" });
      expect(await switches()).toEqual([]);
      expect(await audit("ai.switch.on")).toEqual([]);
    });
  }

  test("triage_ac_005 (a form of another version): 409 changed, no row", async () => {
    const res = await turnOn({ form_version: 2 });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "changed" });
    expect(await switches()).toEqual([]);
  });

  test("triage_ac_005 (a wrong, a used and a missing code): refused, no row, and a denied audit row for each code", async () => {
    const good = await freshCode(config, admin.userId);
    const wrong = good === "123456" ? "654321" : "123456";
    const refused = await turn({ ...FORM, totp_code: wrong });
    expect(refused.statusCode).toBe(403);
    expect(refused.json()).toEqual({ error: "totp_rejected" });

    expect((await turn({ ...FORM, totp_code: good })).statusCode).toBe(200);
    const again = await turn({ ...FORM, totp_code: good });
    expect(again.statusCode).toBe(403);
    expect(again.json()).toEqual({ error: "totp_rejected" });

    expect((await turn(FORM)).statusCode).toBe(400);
    expect(await switches()).toHaveLength(1);
    expect((await audit("ai.switch.on")).map((row) => row.outcome)).toEqual([
      "denied",
      "ok",
      "denied",
    ]);
  });

  test("triage_ac_005 (five refused codes): the sixth is a 429 and no row", async () => {
    for (let i = 0; i < 5; i++) {
      const good = await freshCode(config, admin.userId);
      const wrong = good === "123456" ? "654321" : "123456";
      expect((await turn({ ...FORM, totp_code: wrong })).statusCode).toBe(403);
    }
    const res = await turnOn();
    expect(res.statusCode).toBe(429);
    expect(res.json()).toEqual({ error: "rate_limited" });
    expect(await switches()).toEqual([]);
  });

  test("triage_ac_005 (nothing to turn on): with no reader yet, or no sender, 409 no_sender and no row", async () => {
    await pool.query("DELETE FROM ai.functions");
    expect(await status()).toMatchObject({ on: false, passed: false, state: "no_sender" });
    const none = await turnOn();
    expect(none.statusCode).toBe(409);
    expect(none.json()).toEqual({ error: "no_sender" });

    await seedFunction(pool, {
      state: "no_sender",
      address: null,
      model: null,
      data_version: null,
    });
    expect((await turnOn()).json()).toEqual({ error: "no_sender" });
    // The reader keeps what the last sender said, and none answers now.
    await seedFunction(pool, { state: "no_sender" });
    expect((await turnOn()).json()).toEqual({ error: "no_sender" });
    // Nor did the reader come back at the server's last start.
    await seedFunction(pool, { read_at: "now() - interval '10 minutes'" });
    await seedInstallation(pool, null, { startedAt: "now() - interval '5 minutes'" });
    expect((await turnOn()).json()).toEqual({ error: "no_sender" });
    // Nor once the key was removed, though the last it wrote was that the stores were silent.
    await seedFunction(pool, {
      state: "stores_silent",
      read_at: "now() - interval '10 minutes'",
    });
    await seedInstallation(pool, "now() - interval '5 minutes'");
    expect((await turnOn()).json()).toEqual({ error: "no_sender" });
    // Nor with that word and no date, which a removal writes only when something is kept: then a
    // reader that is there reads as one that is not.
    await seedInstallation(pool, null, { startedAt: "now() - interval '5 minutes'" });
    expect((await turnOn()).json()).toEqual({ error: "no_sender" });
    // Nor while a reader that never ended a round has only that word.
    await seedFunction(pool, { state: "stores_silent", read_at: "NULL" });
    expect((await turnOn()).json()).toEqual({ error: "no_sender" });
    expect(await switches()).toEqual([]);
  });

  test("triage_ac_005 (a malformed form): a 400, and the code is not spent", async () => {
    const bad: Record<string, unknown>[] = [
      { time_zone: "Mars/Olympus" },
      { time_zone: "+02:00" },
      { time_zone: undefined },
      { data_version: "1" },
      { data_version: 0 },
      { form_version: 1.5 },
      { address: "" },
      { address: "a".repeat(2049) },
      { model: "m".repeat(101) },
      { on: "true" },
      { org_id: org },
      // The code's field is `totp_code`, as in every other route.
      { code: "123456" },
    ];
    for (const change of bad) {
      const code = await freshCode(config, admin.userId);
      const res = await turn({ ...FORM, totp_code: code, ...change });
      expect(res.statusCode, JSON.stringify(change).slice(0, 80)).toBe(400);
      expect(await redis.exists(`totp:replay:${admin.userId}:${code}`)).toBe(0);
    }
    expect(await switches()).toEqual([]);
  });

  test("triage_ac_005 (one transaction): when the audit row cannot be written there is no switch", async () => {
    await pool.query(
      `CREATE FUNCTION refuse_ai_switch() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN IF NEW.org_id = '${org}' AND NEW.action = 'ai.switch.on' THEN
              RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$`,
    );
    await pool.query(
      "CREATE TRIGGER refuse_ai_switch BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION refuse_ai_switch()",
    );
    try {
      expect((await turnOn()).statusCode).toBe(503);
      expect(await switches()).toEqual([]);
    } finally {
      await pool.query("DROP FUNCTION refuse_ai_switch CASCADE");
    }
  });
});

describe("triage_ac_005 — turning it off", () => {
  test("triage_ac_005 (off): no code, at once, with its row and its audit row, which names the model and the form it ends", async () => {
    expect((await turnOn()).statusCode).toBe(200);
    const res = await turn({ on: false });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ on: false, at: expect.any(String) });
    expect((await switches()).map((row) => row.turned_on)).toEqual([true, false]);
    expect((await audit("ai.switch.off")).map((row) => [row.outcome, row.detail])).toEqual([
      ["ok", { function: "triage", model: RECIPIENT.model, form_version: "1" }],
    ]);
    expect(await status()).toMatchObject({
      on: false,
      confirm_again: false,
      switched: { on: false, by: admin.email },
    });
  });

  test("triage_ac_005 (off with a code): a field too many, 400", async () => {
    const code = await freshCode(config, admin.userId);
    expect((await turn({ on: false, totp_code: code })).statusCode).toBe(400);
    expect(await switches()).toEqual([]);
  });
});

describe("triage_ac_020 — a version whose AI has not passed", () => {
  const versions: [string, FunctionSeed][] = [
    ["with no record", { passed: false, evaluation: null }],
    ["with a record that misses the bar", { passed: false, evaluation: { ...EVALUATION } }],
    [
      "whose sender has ended",
      { passed: false, state: "not_passed", address: null, model: null, data_version: null },
    ],
  ];
  for (const [name, seed] of versions) {
    test(`triage_ac_020 (${name}): a right code turns nothing on and leaves no row, and off is taken`, async () => {
      expect((await turnOn()).statusCode).toBe(200);
      await seedFunction(pool, seed);
      expect(await status()).toMatchObject({ on: false, passed: false });
      const res = await turnOn();
      expect(res.statusCode).toBe(409);
      expect(res.json()).toEqual({ error: "not_passed" });
      expect(await switches()).toHaveLength(1);
      expect((await turn({ on: false })).statusCode).toBe(200);
      expect((await switches()).map((row) => row.turned_on)).toEqual([true, false]);
    });
  }

  test("triage_ac_020 (a later version passes): the function is on again by the same switch", async () => {
    expect((await turnOn()).statusCode).toBe(200);
    await seedFunction(pool, { passed: false, evaluation: null });
    expect((await status()).on).toBe(false);
    await seedFunction(pool);
    expect((await status()).on).toBe(true);
    expect(await switches()).toHaveLength(1);
  });
});
