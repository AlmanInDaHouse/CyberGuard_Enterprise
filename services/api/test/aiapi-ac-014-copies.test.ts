import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  RECIPIENT,
  SENT_AT,
  seedCopy,
  seedInstallation,
  seedMark,
  seedText,
} from "./helpers/ai.js";
import { buildTestApp } from "./helpers/db.js";
import { type Principal, request, seedAgent, signedIn } from "./helpers/response.js";

// triage_ac_014 [A] (SPEC-039 §Operational §10 and §11; blocks CI): the copy of what was sent. An
// analyst asks for an event's and gets the text and the names back, with two audit rows; it says the
// computer and the time of the event the names are of; nobody but who asked gets it; past its hour
// it is gone, deleted or not. The reader's part, which writes `ai.copies`, is seeded.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const TIME = "2026-12-20T10:11:12.345Z";

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let org = "";
let orgs = 0;
let analyst: Principal;
let agent = "";

const ask = (event_id: string, agent_id = agent, as = analyst) =>
  request(app, as, "POST", "/v1/ai/copies", { agent_id, event_id });

async function asked(eventId: string, agentId = agent): Promise<string> {
  const res = await ask(eventId, agentId);
  expect(res.statusCode, res.body).toBe(202);
  const body = res.json() as { request_id: string };
  expect(Object.keys(body)).toEqual(["request_id"]);
  return body.request_id;
}

const open = (id: string, as = analyst) => request(app, as, "GET", `/v1/ai/copies/${id}`);

async function audit() {
  const r = await pool.query<Record<string, unknown>>(
    `SELECT action, outcome, user_id, target_id, detail FROM audit_log
      WHERE org_id = $1 AND action LIKE 'ai.copy.%' ORDER BY id`,
    [org],
  );
  return r.rows;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
});
beforeEach(async () => {
  orgs += 1;
  org = `aiapi-014-copies-${RUN}-${orgs}`;
  analyst = await signedIn(config, org, "analyst");
  agent = await seedAgent(pool, { orgId: org });
  await seedInstallation(pool);
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("triage_ac_014 — the copy", () => {
  test("triage_ac_014 (the copy): it waits for the reader, then has both texts, the recipient and the event, with two audit rows", async () => {
    const t = await seedText(pool, { orgId: org, agentId: agent, rating: "high" });
    const id = await asked(t.eventId);
    expect((await open(id)).json()).toEqual({ state: "waiting" });
    expect((await audit()).map((row) => row.action)).toEqual(["ai.copy.request"]);

    await seedCopy(pool, {
      requestId: id,
      orgId: org,
      namedText: "user: <b>ana</b>",
      from: { agentId: agent, eventId: t.eventId, computer: "PC-1", time: TIME },
    });
    const res = await open(id);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.json()).toEqual({
      state: "ready",
      text: "user: <user-1>",
      named_text: "user: <b>ana</b>",
      event: { agent_id: agent, event_id: t.eventId, computer: "PC-1", time: TIME },
      same_event: true,
      address: RECIPIENT.address,
      model: RECIPIENT.model,
      sent_at: SENT_AT,
      kept_until: expect.any(String),
    });
    const row = {
      outcome: "ok",
      user_id: analyst.userId,
      target_id: t.eventId,
      detail: { agent_id: agent, request_id: id },
    };
    expect(await audit()).toEqual([
      { action: "ai.copy.request", ...row },
      { action: "ai.copy.read", ...row },
    ]);
  });

  test("triage_ac_014 (another event of the act): it says the computer and the time of the event the names are from", async () => {
    const first = await seedAgent(pool, { orgId: org });
    const t = await seedText(pool, { orgId: org, agentId: first, rating: "medium" });
    const eventId = await seedMark(pool, { orgId: org, agentId: agent, textId: t.textId });
    const id = await asked(eventId);
    await seedCopy(pool, {
      requestId: id,
      orgId: org,
      from: { agentId: first, eventId: t.eventId, computer: null, time: TIME },
    });
    expect((await open(id)).json()).toMatchObject({
      state: "ready",
      event: { agent_id: first, event_id: t.eventId, computer: null, time: TIME },
      same_event: false,
      address: RECIPIENT.address,
    });
  });

  test("triage_ac_014 (where it went): the recipient, the model asked and the time are the copy's, though its event took another text or its text has ended", async () => {
    const t = await seedText(pool, { orgId: org, agentId: agent, rating: "high" });
    const id = await asked(t.eventId);
    const went = {
      address: "https://before.invalid/v1/decide",
      model: "model-before",
      sentAt: "2026-12-20T10:12:00.000Z",
    };
    await seedCopy(pool, {
      requestId: id,
      orgId: org,
      from: { agentId: agent, eventId: t.eventId, computer: "PC-1", time: TIME },
      went,
    });
    const said = { address: went.address, model: went.model, sent_at: went.sentAt };
    expect((await open(id)).json()).toMatchObject(said);

    // The computer sent the event again and it says another act.
    const other = await seedText(pool, { orgId: org, agentId: agent, rating: "low" });
    await pool.query(
      "UPDATE ai.event_marks SET text_id = $1 WHERE org_id = $2 AND agent_id = $3 AND event_id = $4",
      [other.textId, org, agent, t.eventId],
    );
    expect((await open(id)).json()).toMatchObject(said);

    await pool.query("DELETE FROM ai.event_marks WHERE org_id = $1", [org]);
    await pool.query("DELETE FROM ai.texts WHERE org_id = $1", [org]);
    expect((await open(id)).json()).toMatchObject({
      ...said,
      event: { agent_id: agent, event_id: t.eventId, computer: "PC-1", time: TIME },
      same_event: true,
    });
  });

  test("triage_ac_014 (another user): the copy of one is a 404 to another analyst, to an admin and to another org, with no audit row", async () => {
    const t = await seedText(pool, { orgId: org, agentId: agent });
    const id = await asked(t.eventId);
    await seedCopy(pool, {
      requestId: id,
      orgId: org,
      from: { agentId: agent, eventId: t.eventId, computer: "PC-1", time: TIME },
    });
    const others = [
      await signedIn(config, org, "analyst"),
      await signedIn(config, org, "admin"),
      await signedIn(config, `${org}-other`, "admin"),
    ];
    for (const as of others) {
      const res = await open(id, as);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
    expect((await audit()).map((row) => row.action)).toEqual(["ai.copy.request"]);
  });

  test("triage_ac_014 (a refusal of the reader's): the 31st of an hour and an event with no text say so, and are no read", async () => {
    for (const reason of ["too_many", "no_text"] as const) {
      const id = await asked(globalThis.crypto.randomUUID());
      await seedCopy(pool, { requestId: id, orgId: org, reason });
      expect((await open(id)).json()).toEqual({ state: "refused", reason });
    }
    expect((await audit()).map((row) => row.action)).toEqual([
      "ai.copy.request",
      "ai.copy.request",
    ]);
  });

  test("triage_ac_014 (after an hour): a copy past its end is a 404 though nobody deleted it, and so is a request that nobody answered", async () => {
    const t = await seedText(pool, { orgId: org, agentId: agent });
    const from = { agentId: agent, eventId: t.eventId, computer: "PC-1", time: TIME };
    const kept = await asked(t.eventId);
    await seedCopy(pool, {
      requestId: kept,
      orgId: org,
      from,
      madeAt: "now() - interval '59 minutes'",
    });
    expect((await open(kept)).statusCode).toBe(200);
    const gone = await asked(t.eventId);
    await seedCopy(pool, {
      requestId: gone,
      orgId: org,
      from,
      madeAt: "now() - interval '61 minutes'",
    });
    expect((await open(gone)).statusCode).toBe(404);
    const unanswered = await asked(t.eventId);
    await pool.query(
      "UPDATE ai.copy_requests SET created_at = now() - interval '61 minutes' WHERE request_id = $1",
      [unanswered],
    );
    expect((await open(unanswered)).statusCode).toBe(404);
    expect((await open(globalThis.crypto.randomUUID())).statusCode).toBe(404);
    expect((await open("not-an-id")).statusCode).toBe(404);
  });

  test("triage_ac_014 (the read's row first): when it cannot be written the copy is not sent", async () => {
    const t = await seedText(pool, { orgId: org, agentId: agent });
    const id = await asked(t.eventId);
    await seedCopy(pool, {
      requestId: id,
      orgId: org,
      from: { agentId: agent, eventId: t.eventId, computer: "PC-1", time: TIME },
    });
    await pool.query(
      `CREATE FUNCTION refuse_ai_read() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN IF NEW.org_id = '${org}' AND NEW.action = 'ai.copy.read' THEN
              RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$`,
    );
    await pool.query(
      "CREATE TRIGGER refuse_ai_read BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION refuse_ai_read()",
    );
    try {
      const res = await open(id);
      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual({ error: "ai_unavailable" });
    } finally {
      await pool.query("DROP FUNCTION refuse_ai_read CASCADE");
    }
  });

  test("triage_ac_014 (a HEAD): it answers 404 and records no read, since it would show no copy", async () => {
    const t = await seedText(pool, { orgId: org, agentId: agent });
    const id = await asked(t.eventId);
    await seedCopy(pool, {
      requestId: id,
      orgId: org,
      from: { agentId: agent, eventId: t.eventId, computer: "PC-1", time: TIME },
    });
    const res = await app.inject({
      method: "HEAD",
      url: `/v1/ai/copies/${id}`,
      cookies: { cgsess: analyst.token },
    });
    expect(res.statusCode).toBe(404);
    expect((await audit()).map((row) => row.action)).toEqual(["ai.copy.request"]);
  });

  test("triage_ac_014 (whose computer): a computer the org does not have is a 404 and asks for nothing; a malformed body is a 400", async () => {
    const theirs = await seedAgent(pool, { orgId: `${org}-other` });
    const event = globalThis.crypto.randomUUID();
    for (const id of [theirs, globalThis.crypto.randomUUID()]) {
      const res = await ask(event, id);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
    expect((await ask("x")).statusCode).toBe(400);
    const extra = await request(app, analyst, "POST", "/v1/ai/copies", {
      agent_id: agent,
      event_id: event,
      user_id: analyst.userId,
    });
    expect(extra.statusCode).toBe(400);
    const r = await pool.query("SELECT 1 FROM ai.copy_requests WHERE org_id = $1", [org]);
    expect(r.rows).toEqual([]);
  });
});
