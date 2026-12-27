import { fileURLToPath, pathToFileURL } from "node:url";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { seedFunction, seedInstallation, seedUsage } from "./helpers/ai.js";
import { buildTestApp } from "./helpers/db.js";
import { type Principal, request, signedIn } from "./helpers/response.js";

// triage_ac_016 [A] (SPEC-039 §Operational §7; blocks CI): the cost of today and of this month, UTC,
// is the tokens by the last price an admin wrote, in exact decimals; with no price, the tokens
// alone. The texts whose tokens were estimated are counted. Whether the month passed the amount is
// held to what the reader of services/ai answers for the same rows, which decides its email: that
// module is loaded by its place, since production code is not shared between services.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const TODAY = "(now() AT TIME ZONE 'UTC')::date";
const MONTH = "date_trunc('month', now() AT TIME ZONE 'UTC')::date";
const PRICE = {
  input_per_million: "0.04",
  output_per_million: "0",
  currency: "USD",
  notice_amount: "50",
};

const READER = fileURLToPath(new URL("../../ai/src/reader/spending.ts", import.meta.url));
interface Reader {
  noticeAmounts(db: pg.Pool, at: Date): Promise<number>;
}

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let org = "";
let orgs = 0;
let admin: Principal;

const set = (body: Record<string, unknown>) =>
  request(app, admin, "POST", "/v1/ai/triage/price", body);

interface Money {
  price: Record<string, unknown> | null;
  spending: Record<"today" | "month", Record<string, unknown>>;
  amount_passed: boolean | null;
}
async function money(): Promise<Money> {
  const res = await request(app, admin, "GET", "/v1/ai");
  expect(res.statusCode, res.body).toBe(200);
  return (res.json() as { admin: Money }).admin;
}

/** Whether the reader tells the org, by email, that the month passed the amount. */
async function told(): Promise<boolean> {
  const { noticeAmounts } = (await import(pathToFileURL(READER).href)) as Reader;
  await pool.query("DELETE FROM ai.notices WHERE org_id = $1", [org]);
  const now = await pool.query<{ at: Date }>("SELECT now() AS at");
  await noticeAmounts(pool, now.rows[0]?.at as Date);
  const r = await pool.query(
    "SELECT 1 FROM ai.notices WHERE org_id = $1 AND kind = 'amount_passed'",
    [org],
  );
  return r.rows.length === 1;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
  await seedInstallation(pool);
  await seedFunction(pool);
});
beforeEach(async () => {
  orgs += 1;
  org = `aiapi-016-${RUN}-${orgs}`;
  admin = await signedIn(config, org, "admin");
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("triage_ac_016 — the price", () => {
  test("triage_ac_016 (the price): written with its user and its audit row, and answered as GET /v1/ai gives it", async () => {
    const res = await set(PRICE);
    expect(res.statusCode, res.body).toBe(200);
    const price = {
      input_per_million: "0.040000",
      output_per_million: "0.000000",
      currency: "USD",
      notice_amount: "50.00",
      at: expect.any(String),
    };
    expect(res.json()).toEqual(price);
    expect((await money()).price).toEqual(res.json());
    const rows = await pool.query(
      `SELECT a.detail, a.outcome, a.occurred_at = p.created_at AS together, p.user_id
         FROM ai.prices p JOIN audit_log a ON a.org_id = p.org_id AND a.action = 'ai.price.set'
        WHERE p.org_id = $1`,
      [org],
    );
    expect(rows.rows).toEqual([
      {
        detail: {
          function: "triage",
          input_per_million: "0.040000",
          output_per_million: "0.000000",
          currency: "USD",
          notice_amount: "50.00",
        },
        outcome: "ok",
        together: true,
        user_id: admin.userId,
      },
    ]);
    expect((await set({ ...PRICE, notice_amount: null })).json()).toMatchObject({
      notice_amount: null,
    });
  });

  test("triage_ac_016 (a malformed price): a 400 and no row", async () => {
    const bad: Record<string, unknown>[] = [
      { input_per_million: 0.04 },
      { input_per_million: "-1" },
      { input_per_million: "1e3" },
      { input_per_million: "0.0000001" },
      { output_per_million: "1000000" },
      { output_per_million: "" },
      { currency: "GBP" },
      { notice_amount: "0" },
      { notice_amount: "0.00" },
      { notice_amount: "1.001" },
      { notice_amount: undefined },
      { function: "triage" },
    ];
    for (const change of bad) {
      const res = await set({ ...PRICE, ...change });
      expect(res.statusCode, JSON.stringify(change)).toBe(400);
    }
    expect((await money()).price).toBeNull();
  });
});

describe("triage_ac_016 — the cost", () => {
  test("triage_ac_016 (the cost): today's and the month's tokens by the last price, and the estimated ones counted; the month before is in neither", async () => {
    await seedUsage(pool, org, TODAY, { texts: 10, input: 4_000_000, output: 90, estimated: 3 });
    // The first of the month, when that is not today: then the month is today alone.
    const first = await pool.query<{ same: boolean }>(`SELECT ${TODAY} = ${MONTH} AS same`);
    const alone = first.rows[0]?.same === true;
    if (!alone) {
      await seedUsage(pool, org, MONTH, { texts: 5, input: 1_000_000, output: 10, estimated: 1 });
    }
    await seedUsage(pool, org, `${MONTH} - 1`, { texts: 900, input: 90_000_000, output: 9 });
    await seedUsage(pool, `${org}-other`, TODAY, { texts: 7, input: 70_000_000, output: 7 });

    const today = { texts: 10, input_tokens: 4_000_000, output_tokens: 90, estimated: 3 };
    const month = alone
      ? today
      : { texts: 15, input_tokens: 5_000_000, output_tokens: 100, estimated: 4 };
    expect((await money()).spending).toEqual({
      today: { ...today, cost: null },
      month: { ...month, cost: null },
    });

    await set({ ...PRICE, input_per_million: "9", output_per_million: "9" });
    await set({ ...PRICE, input_per_million: "0.05" });
    expect((await money()).spending).toEqual({
      today: { ...today, cost: "0.20" },
      month: { ...month, cost: alone ? "0.20" : "0.25" },
    });
  });

  test("triage_ac_016 (the amount): the month passes it by its cost before any rounding, as the reader's email has it; with no price or no amount there is nothing to pass", async () => {
    const spend = async (input: number) => {
      await pool.query("DELETE FROM ai.usage WHERE org_id = $1", [org]);
      if (input > 0) await seedUsage(pool, org, TODAY, { texts: 1, input, output: 0 });
    };
    await spend(2_510_000);
    expect((await money()).amount_passed).toBeNull();
    await set({ ...PRICE, notice_amount: null });
    expect((await money()).amount_passed).toBeNull();
    expect(await told()).toBe(false);

    await set({ ...PRICE, notice_amount: "0.10" });
    // 0.1004 passes 0.10, and both read 0.10. At the amount, or under it, nothing is passed.
    for (const [input, passed] of [
      [2_510_000, true],
      [2_500_000, false],
      [2_490_000, false],
      [0, false],
    ] as const) {
      await spend(input);
      const now = await money();
      if (input > 0) expect(now.spending.month.cost).toBe("0.10");
      expect(now.amount_passed, String(input)).toBe(passed);
      expect(await told(), String(input)).toBe(passed);
    }
  });

  test("triage_ac_016 (exact decimals): a cost whose floating point falls short of the half cent is rounded as it is", async () => {
    // 1.005 is 1.00499... in floating point, and would round to 1.00.
    await seedUsage(pool, org, TODAY, { texts: 1, input: 1_000_000, output: 0 });
    await set({ ...PRICE, input_per_million: "1.005" });
    expect((await money()).spending.today.cost).toBe("1.01");
    // More tokens than a 32-bit count holds.
    await pool.query("DELETE FROM ai.usage WHERE org_id = $1", [org]);
    await seedUsage(pool, org, TODAY, { texts: 1, input: 9_000_000_000, output: 3 });
    await set({ ...PRICE, input_per_million: "0.1", output_per_million: "0.000001" });
    expect((await money()).spending.today).toMatchObject({
      input_tokens: 9_000_000_000,
      cost: "900.00",
    });
  });
});
