import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { buildTestApp } from "./helpers/db.js";
import { type IngestHarness, startIngestHarness } from "./helpers/ingest-harness.js";
import {
  type OrderObject,
  type OrderSeed,
  type Principal,
  type Submission,
  request,
  seedAgent,
  seedLaunch,
  seedOrder,
  signedIn,
  submit,
} from "./helpers/response.js";

// responseapi_ac_006 — SPEC-037 §Data contracts §7: the orders of the org, one and in a list. An
// order's state is its outcome when it has one, a report after the expiry included; else `expired`
// once its time passed; else `sent` once an answer carried it; else `pending`. The list is newest
// first, filtered by agent, act and state, in pages. And, through ingest, an order the api makes
// reaches its agent's next answer and reads as the agent reports it.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-006-${PREFIX}`;
const EXPIRED = {
  createdAt: "now() - interval '1 hour'",
  expiresAt: "now() - interval '45 minutes'",
} as const;
const OUTCOMES = [
  "done",
  "already",
  "not_found",
  "protected",
  "denied",
  "failed",
  "interrupted",
  "refused",
];

interface Page {
  items: OrderObject[];
  next_cursor: string | null;
}

let config: Config;
let pool: pg.Pool;
let app: FastifyInstance;
let close: () => Promise<void>;
let keyId = "";
let analyst: Principal;

async function list(who: Principal, query = ""): Promise<Page> {
  const res = await request(app, who, "GET", `/v1/response/orders${query}`);
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as Page;
}

const idsOf = (page: Page) => page.items.map((item) => item.command_id);

async function detail(who: Principal, id: string): Promise<OrderObject> {
  const res = await request(app, who, "GET", `/v1/response/orders/${id}`);
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as OrderObject;
}

/** An org of its own with an analyst, an agent, and an order per element of `seeds`; the ids. */
async function orgWith(name: string, seeds: Partial<OrderSeed>[]) {
  const orgId = `${ORG}-${name}`;
  const who = await signedIn(config, orgId);
  const agentId = await seedAgent(pool, { orgId, keyId });
  const ids: string[] = [];
  for (const [i, seed] of seeds.entries()) {
    ids.push(await seedOrder(config, { orgId, agentId, sequence: i + 1, ...seed }));
  }
  return { orgId, who, agentId, ids };
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
  keyId = (await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE)).id;
  analyst = await signedIn(config, ORG);
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("responseapi_ac_006 — an order", () => {
  test("the submission, the list and the detail answer one object, of §7's members", async () => {
    const agentId = await seedAgent(pool, { orgId: ORG, keyId, hostname: "PE-01" });
    const reason = "Ransomware on it: \u{1F512} ticket 4411";
    const res = await submit(config, app, analyst, "isolate", { agent_ids: [agentId], reason });
    const order = (res.json() as Submission).items[0]?.order as OrderObject;
    expect(order).toEqual({
      command_id: expect.stringMatching(/^[0-9a-f-]{36}$/),
      agent_id: agentId,
      hostname: "PE-01",
      action: "isolate",
      target: null,
      reason,
      ordered_by_email: analyst.email,
      issued_at: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/),
      expires_at: new Date(Date.parse(order.issued_at) + 15 * 60 * 1000).toISOString(),
      first_sent_at: null,
      outcome: null,
      outcome_detail: null,
      outcome_step: null,
      outcome_at: null,
      recorded_at: null,
      state: "pending",
    });
    expect(await detail(analyst, order.command_id)).toEqual(order);
    expect((await list(analyst, `?agent_id=${agentId}`)).items).toEqual([order]);

    const eventId = await seedLaunch(config, { orgId: ORG, agentId, pid: 88 });
    const killed = (
      await submit(config, app, analyst, "kill", { event_id: eventId })
    ).json() as OrderObject;
    expect(killed.target).toEqual({
      event_id: eventId,
      pid: 88,
      image_path: "C:\\Probe\\probe.exe",
    });
    expect(await detail(analyst, killed.command_id)).toEqual(killed);
  });

  test("another org's order, or none, is a 404, and in no list", async () => {
    const other = await orgWith("other", [{}]);
    for (const id of [other.ids[0], globalThis.crypto.randomUUID()]) {
      const res = await request(app, analyst, "GET", `/v1/response/orders/${id}`);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
    expect(idsOf(await list(analyst, "?limit=200"))).not.toContain(other.ids[0]);
    expect((await list(analyst, `?agent_id=${other.agentId}`)).items).toEqual([]);
  });

  test("an orderer no longer in the org reads as null", async () => {
    const elsewhere = await signedIn(config, `${ORG}-elsewhere`);
    const { who, ids } = await orgWith("gone", [{ orderedBy: elsewhere.userId }, {}]);
    for (const id of ids) expect((await detail(who, id)).ordered_by_email).toBeNull();
  });
});

describe("responseapi_ac_006 — the states", () => {
  test("pending, sent, expired whether or not it was sent, and each outcome, before the expiry and after", async () => {
    const sent = { firstSentAt: "now()" };
    const seeds: [string, Partial<OrderSeed>][] = [
      ["pending", {}],
      ["sent", sent],
      ["expired", EXPIRED],
      ["expired", { ...EXPIRED, ...sent }],
      ...OUTCOMES.map((outcome): [string, Partial<OrderSeed>] => [outcome, { ...sent, outcome }]),
      // A report that came after the expiry is the order's outcome.
      ["done", { ...EXPIRED, ...sent, outcome: "done" }],
    ];
    const { who, ids } = await orgWith(
      "states",
      seeds.map(([, seed]) => seed),
    );
    const states = new Map(
      (await list(who, "?limit=200")).items.map((i) => [i.command_id, i.state]),
    );
    expect(ids.map((id) => states.get(id))).toEqual(seeds.map(([state]) => state));
    for (const [i, id] of ids.entries()) {
      expect((await detail(who, id)).state).toBe(seeds[i]?.[0]);
    }
    // And the filter gives each state's own.
    for (const state of new Set(seeds.map(([s]) => s))) {
      const expected = ids.filter((_, i) => seeds[i]?.[0] === state);
      expect(idsOf(await list(who, `?state=${state}`)).sort(), state).toEqual(expected.sort());
    }
  });

  test("a report's detail and step are answered as recorded", async () => {
    const { who, ids } = await orgWith("reports", [
      { outcome: "failed", detail: "no_address" },
      { outcome: "refused", step: "replay" },
    ]);
    const [failed, refused] = [await detail(who, ids[0] ?? ""), await detail(who, ids[1] ?? "")];
    expect(failed).toMatchObject({
      outcome: "failed",
      outcome_detail: "no_address",
      outcome_step: null,
    });
    expect(refused).toMatchObject({ outcome: "refused", outcome_step: "replay", state: "refused" });
    expect(Date.parse(String(failed.recorded_at))).toBeGreaterThan(Date.now() - 60_000);
    expect(failed.outcome_at).toBe(failed.recorded_at);
  });
});

describe("responseapi_ac_006 — the list", () => {
  test("filters by agent, act and state, and by all three", async () => {
    const { orgId, who, agentId, ids } = await orgWith("filters", [
      { action: "isolate", outcome: "done" },
      { action: "release" },
      { action: "kill", outcome: "done" },
      { action: "kill" },
    ]);
    const second = await seedAgent(pool, { orgId, keyId });
    const [isolated, released, killed, killing] = ids;
    const elsewhere = await seedOrder(config, {
      orgId,
      agentId: second,
      sequence: 1,
      action: "kill",
    });
    const cases: [string, (string | undefined)[]][] = [
      ["", [isolated, released, killed, killing, elsewhere]],
      [`?agent_id=${agentId}`, [isolated, released, killed, killing]],
      [`?agent_id=${second.toUpperCase()}`, [elsewhere]],
      ["?action=kill", [killed, killing, elsewhere]],
      ["?state=done", [isolated, killed]],
      [`?agent_id=${agentId}&action=kill&state=pending`, [killing]],
      [`?agent_id=${second}&state=done`, []],
    ];
    for (const [query, expected] of cases) {
      expect(new Set(idsOf(await list(who, query))), query).toEqual(new Set(expected));
    }
  });

  test.each([
    "?agent_id=not-a-uuid",
    "?action=reboot",
    "?action=",
    "?state=active",
    "?state=",
    "?state=done&state=sent",
    "?cursor=bm90LWEtY3Vyc29y",
  ])("%s is a 400", async (query) => {
    const res = await request(app, analyst, "GET", `/v1/response/orders${query}`);
    expect(res.statusCode, res.body).toBe(400);
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  test("newest first, in pages, those of one instant in the order of their ids", async () => {
    const at = (minute: number) => ({
      createdAt: `timestamptz '2026-12-25 10:0${minute}:00.000001+00'`,
    });
    const { orgId, who, ids } = await orgWith("pages", [at(1), at(5), at(5), at(5), at(9)]);
    const expected = await pool.query<{ command_id: string }>(
      `SELECT command_id FROM ingest.response_orders WHERE org_id = $1
        ORDER BY created_at DESC, command_id DESC`,
      [orgId],
    );
    const got: string[] = [];
    let cursor: string | null = null;
    do {
      const page: Page = await list(who, `?limit=2${cursor === null ? "" : `&cursor=${cursor}`}`);
      expect(page.items.length).toBeLessThanOrEqual(2);
      got.push(...idsOf(page));
      cursor = page.next_cursor;
    } while (cursor !== null);
    expect(got).toEqual(expected.rows.map((r) => r.command_id));
    expect([got[0], got[4]]).toEqual([ids[4], ids[0]]);
  });
});

describe("responseapi_ac_006 — through ingest", () => {
  /** Ingest enrolls the org `default` alone (SPEC-025 §Operational §1). */
  let admin: Principal;
  let ingest: IngestHarness;

  beforeAll(async () => {
    admin = await signedIn(config, "default", "admin");
    ingest = await startIngestHarness(config);
  });
  afterAll(async () => {
    await ingest?.close();
  });

  test("an order reaches its agent's next answer as it was signed, and reads as the agent reports it", async () => {
    const issued = await request(app, admin, "POST", "/v1/enrollment-tokens", { uses: 1 });
    const identity = await ingest.enroll((issued.json() as { token: string }).token);
    const state = { key_id: keyId, last_sequence: 0, isolation: "none", isolation_since: null };
    const order = async () =>
      (
        (
          await submit(config, app, admin, "isolate", { agent_ids: [identity.agentId] })
        ).json() as Submission
      ).items[0];

    // It has no channel until it says so.
    expect((await order())?.refused).toBe("no_channel");
    const first = await ingest.heartbeat(identity, { command_state: state });
    expect(first.status, first.body).toBe(200);
    const made = (await order())?.order as OrderObject;
    expect(made.state).toBe("pending");

    const answer = await ingest.heartbeat(identity, { command_state: state });
    const { commands } = JSON.parse(answer.body) as { commands: Record<string, unknown>[] };
    const stored = await pool.query<{ command: unknown }>(
      "SELECT command FROM ingest.response_orders WHERE command_id = $1",
      [made.command_id],
    );
    expect(commands).toEqual([stored.rows[0]?.command]);
    expect(await detail(admin, made.command_id)).toMatchObject({ state: "sent", outcome: null });

    const at = new Date().toISOString();
    const report = await ingest.heartbeat(identity, {
      command_state: { ...state, last_sequence: 1, isolation: "isolated", isolation_since: at },
      command_results: [
        { command_id: made.command_id, outcome: "done", detail: null, step: null, at },
      ],
    });
    expect(report.status, report.body).toBe(200);
    expect(await detail(admin, made.command_id)).toMatchObject({
      state: "done",
      outcome: "done",
      outcome_at: at,
    });
    const agent = await request(app, admin, "GET", `/v1/agents/${identity.agentId}`);
    expect(agent.json()).toMatchObject({
      response: { status: "ready", isolation: "isolated", isolation_since: at },
    });
  });
});
