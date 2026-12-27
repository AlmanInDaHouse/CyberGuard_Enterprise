import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { RECIPIENT, seedInstallation, seedMark, seedText } from "./helpers/ai.js";
import { buildTestApp } from "./helpers/db.js";
import { type Principal, request, seedAgent, signedIn } from "./helpers/response.js";

// triage_ac_013 [A] (SPEC-039 §Data contracts §4; blocks CI): the marks as the api gives them. Each
// event has its rating, `waiting`, or `not_rated` with why; one with no row, of another org, of
// another agent with the same id, or past its end has no item. An item with a rating, and no other,
// says that an AI made it.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `aiapi-013-marks-${PREFIX}`;
const OTHER = `aiapi-013-other-${PREFIX}`;

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let viewer: Principal;
let agent = "";
let agent2 = "";

interface Mark {
  agent_id: string;
  event_id: string;
  state: string;
  rating: string | null;
  reason: string | null;
  [member: string]: unknown;
}

const get = (pairs: string) =>
  request(app, viewer, "GET", `/v1/ai/marks?pairs=${encodeURIComponent(pairs)}`);

async function marksOf(...pairs: [string, string][]): Promise<Mark[]> {
  const res = await get(pairs.map((p) => p.join(".")).join(","));
  expect(res.statusCode, res.body).toBe(200);
  return (res.json() as { marks: Mark[] }).marks;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
  viewer = await signedIn(config, ORG, "viewer");
  agent = await seedAgent(pool, { orgId: ORG });
  agent2 = await seedAgent(pool, { orgId: ORG });
  await seedInstallation(pool);
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("triage_ac_013 — the mark", () => {
  test("triage_ac_013 (the item of a rating): every member of §Data contracts §4, by an AI", async () => {
    const t = await seedText(pool, {
      orgId: ORG,
      agentId: agent,
      rating: "high",
      probability: 0.8749,
      leading: "takes_secrets",
      answeredBy: "model-a-0117",
    });
    const [mark, ...more] = await marksOf([agent, t.eventId]);
    expect(more).toEqual([]);
    expect(mark).toEqual({
      agent_id: agent,
      event_id: t.eventId,
      state: "rated",
      rating: "high",
      probability: 0.87,
      leading: "takes_secrets",
      model: "model-a-0117",
      generated_by: "ai",
      rated_at: expect.stringMatching(/^\d{4}-.*Z$/),
      reason: null,
      kept_until: expect.stringMatching(/^\d{4}-.*Z$/),
    });
  });

  test("triage_ac_013 (the items with no rating): the state and the reason, and nobody's making", async () => {
    const waiting = await seedText(pool, { orgId: ORG, agentId: agent, state: "waiting" });
    const refused = await seedText(pool, {
      orgId: ORG,
      agentId: agent,
      state: "not_rated",
      reason: "bad_answer",
    });
    // A text whose answer was refused can say who gave it, and no rating was made.
    await pool.query(
      "UPDATE ai.texts SET answered_by = 'model-a', answered_at = now() WHERE text_id = $1",
      [refused.textId],
    );
    const cut = await seedMark(pool, { orgId: ORG, agentId: agent, reason: "unavailable" });
    const marks = await marksOf([agent, cut], [agent, waiting.eventId], [agent, refused.eventId]);
    const nothing = {
      agent_id: agent,
      rating: null,
      probability: null,
      leading: null,
      model: null,
      generated_by: null,
      rated_at: null,
      kept_until: expect.any(String),
    };
    expect(marks).toEqual([
      { ...nothing, event_id: cut, state: "not_rated", reason: "unavailable" },
      { ...nothing, event_id: waiting.eventId, state: "waiting", reason: null },
      { ...nothing, event_id: refused.eventId, state: "not_rated", reason: "bad_answer" },
    ]);
  });

  test("triage_ac_013 (whose mark): an event of a rated act takes its text; no row, another agent's or another org's has no item", async () => {
    const t = await seedText(pool, { orgId: ORG, agentId: agent });
    const again = await seedMark(pool, { orgId: ORG, agentId: agent2, textId: t.textId });
    const theirs = await seedAgent(pool, { orgId: OTHER });
    const foreign = await seedText(pool, { orgId: OTHER, agentId: theirs, rating: "high" });
    const marks = await marksOf(
      [agent2, again],
      [agent2, t.eventId],
      [theirs, foreign.eventId],
      [agent, globalThis.crypto.randomUUID()],
    );
    expect(marks.map((m) => [m.agent_id, m.event_id, m.rating])).toEqual([[agent2, again, "low"]]);
  });

  test("triage_ac_015 (no route gives a row past its end): a mark whose end passed and that nobody deleted has no item", async () => {
    const before = "now() - interval '719 hours'";
    const past = "now() - interval '721 hours'";
    const kept = await seedText(pool, { orgId: ORG, agentId: agent, arrivedAt: before });
    const gone = await seedText(pool, { orgId: ORG, agentId: agent, arrivedAt: past });
    // An event of now that took a text of 30 days ago ends with it.
    const late = await seedMark(pool, { orgId: ORG, agentId: agent, textId: gone.textId });
    const high = await seedText(pool, {
      orgId: ORG,
      agentId: agent,
      arrivedAt: past,
      rating: "high",
    });
    const keptAlone = await seedMark(pool, { orgId: ORG, agentId: agent, arrivedAt: before });
    const goneAlone = await seedMark(pool, { orgId: ORG, agentId: agent, arrivedAt: past });
    const marks = await marksOf(
      [agent, kept.eventId],
      [agent, gone.eventId],
      [agent, late],
      [agent, high.eventId],
      [agent, keptAlone],
      [agent, goneAlone],
    );
    expect(marks.map((m) => m.event_id)).toEqual([kept.eventId, high.eventId, keptAlone]);
  });

  test("triage_ac_015 (no route gives a row past its end): 30 days after the key was removed there is no mark, and one day before there is", async () => {
    const t = await seedText(pool, { orgId: ORG, agentId: agent, rating: "high" });
    try {
      await seedInstallation(pool, "now() - interval '29 days'");
      expect(await marksOf([agent, t.eventId])).toHaveLength(1);
      await seedInstallation(pool, "now() - interval '31 days'");
      expect(await marksOf([agent, t.eventId])).toEqual([]);
    } finally {
      await seedInstallation(pool);
    }
  });
});

describe("GET /v1/ai/marks — its parameter", () => {
  const id = () => globalThis.crypto.randomUUID();

  test("triage_ac_013 (100 pairs): 100 are answered, in either case, and 101 are a 400", async () => {
    const t = await seedText(pool, { orgId: ORG, agentId: agent });
    const pairs = [
      `${agent}.${t.eventId}`.toUpperCase(),
      ...Array.from({ length: 99 }, () => `${agent}.${id()}`),
    ];
    const res = await get(pairs.join(","));
    expect(res.statusCode, res.body).toBe(200);
    expect((res.json() as { marks: Mark[] }).marks.map((m) => m.event_id)).toEqual([t.eventId]);
    expect((await get([...pairs, `${agent}.${id()}`].join(","))).statusCode).toBe(400);
  });

  test("triage_ac_013 (a malformed list of pairs): a 400", async () => {
    const pair = `${id()}.${id()}`;
    const bad = [
      "",
      ",",
      `${pair},`,
      id(),
      `${pair}.${id()}`,
      `${pair},${pair.toUpperCase()}`,
      "a.b",
    ];
    for (const pairs of bad) {
      const res = await get(pairs);
      expect(res.statusCode, pairs).toBe(400);
      expect(res.json()).toEqual({ error: "bad_request" });
    }
    const none = await request(app, viewer, "GET", "/v1/ai/marks");
    expect(none.statusCode).toBe(400);
    const twice = await request(app, viewer, "GET", `/v1/ai/marks?pairs=${pair}&pairs=${pair}`);
    expect(twice.statusCode).toBe(400);
  });

  test("triage_ac_013 (the recipient): a mark says no address", async () => {
    const t = await seedText(pool, { orgId: ORG, agentId: agent });
    const res = await get(`${agent}.${t.eventId}`);
    expect((res.json() as { marks: Mark[] }).marks).toHaveLength(1);
    expect(res.body).not.toContain(RECIPIENT.address);
  });
});
