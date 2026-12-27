import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  EVALUATION,
  RECIPIENT,
  seedFunction,
  seedInstallation,
  seedMark,
  seedSwitch,
  seedText,
} from "./helpers/ai.js";
import { buildTestApp } from "./helpers/db.js";
import { type Principal, request, seedAgent, signedIn } from "./helpers/response.js";

// triage_ac_014 [A] (SPEC-039 §Operational §5, §6, §8 and §10; blocks CI): what the page AI is told.
// The evaluation's date, model and figures, for an analyst and an admin; whether the model in use is
// that one; the state and since when; the counts by reason; the day a removed key's data goes. The
// address, the model, the price and the spending are an admin's alone.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let org = "";
let orgs = 0;
let admin: Principal;
let analyst: Principal;

async function status(as: Principal): Promise<Record<string, unknown>> {
  const res = await request(app, as, "GET", "/v1/ai");
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as Record<string, unknown>;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
});
beforeEach(async () => {
  orgs += 1;
  org = `aiapi-014-status-${RUN}-${orgs}`;
  admin = await signedIn(config, org, "admin");
  analyst = await signedIn(config, org, "analyst");
  await pool.query("DELETE FROM ai.daily_checks");
  await seedInstallation(pool);
  await seedFunction(pool);
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("triage_ac_014 — the state of the AI", () => {
  test("triage_ac_014 (the whole answer): an admin's has the recipient, and an analyst's is the same without it", async () => {
    const whole = await status(admin);
    expect(whole).toEqual({
      function: "triage",
      passed: true,
      evaluation: EVALUATION,
      on: false,
      confirm_again: false,
      switched: null,
      state: "working",
      state_since: expect.any(String),
      last_answer_at: expect.any(String),
      read_at: expect.any(String),
      model_is_the_evaluated: true,
      model_changed_since: null,
      waiting: 0,
      days: 7,
      not_rated: {},
      removal: null,
      admin: {
        ...RECIPIENT,
        form_version: 1,
        price: null,
        spending: {
          today: { texts: 0, input_tokens: 0, output_tokens: 0, estimated: 0, cost: null },
          month: { texts: 0, input_tokens: 0, output_tokens: 0, estimated: 0, cost: null },
        },
        amount_passed: null,
      },
    });
    const res = await request(app, analyst, "GET", "/v1/ai");
    expect(res.json()).toEqual({ ...whole, admin: null });
    expect(res.body).not.toContain(RECIPIENT.address);
  });

  test("triage_ac_014 (the evaluated model): the record's date, model and figures for both roles, and whether the model in use is that one", async () => {
    await seedFunction(pool, { model: "model-b" });
    for (const as of [admin, analyst]) {
      expect(await status(as)).toMatchObject({
        evaluation: EVALUATION,
        model_is_the_evaluated: false,
      });
    }
    await seedFunction(pool, { evaluation: null, passed: false });
    expect(await status(analyst)).toMatchObject({
      evaluation: null,
      passed: false,
      model_is_the_evaluated: null,
    });
  });

  test("triage_ac_014 (no reader since this version): no sender, and nothing of what it would say", async () => {
    await pool.query("DELETE FROM ai.functions");
    expect(await status(admin)).toMatchObject({
      passed: false,
      evaluation: null,
      on: false,
      state: "no_sender",
      state_since: null,
      last_answer_at: null,
      read_at: null,
      model_is_the_evaluated: null,
      model_changed_since: null,
      admin: { address: null, model: null, data_version: null, form_version: 1 },
    });
  });

  test("triage_ac_014 (the states): the reader's own while its last round is recent, and none since that round when it is not", async () => {
    await seedFunction(pool, {
      state: "key_refused",
      state_since: "'2026-12-20T10:00:00Z'::timestamptz",
      read_at: "now() - interval '110 seconds'",
    });
    expect(await status(analyst)).toMatchObject({
      state: "key_refused",
      state_since: "2026-12-20T10:00:00.000Z",
    });
    await seedFunction(pool, { read_at: "'2026-12-20T11:00:00Z'::timestamptz" });
    expect(await status(analyst)).toMatchObject({
      state: "stores_silent",
      state_since: "2026-12-20T11:00:00.000Z",
      read_at: "2026-12-20T11:00:00.000Z",
    });
  });

  test("triage_ac_014 (the reader is not there): with no round since the server's last start, nor in two minutes, there is no sender and the function is on for nobody", async () => {
    await seedSwitch(pool, org, admin.userId);
    expect(await status(analyst)).toMatchObject({ on: true, state: "working" });

    // The key was removed: the start had no container of the AI, and the row is as the reader left it.
    const ago = (minutes: number) => `now() - interval '${minutes} minutes'`;
    await seedFunction(pool, { read_at: ago(10) });
    const gone = {
      on: false,
      confirm_again: false,
      switched: { on: true, by: null },
      state: "no_sender",
      state_since: null,
    };
    await seedInstallation(pool, ago(5));
    expect(await status(analyst)).toMatchObject({
      ...gone,
      removal: { removed_at: expect.any(String) },
    });
    // With nothing kept, that start writes no date.
    await seedInstallation(pool, null, { startedAt: ago(5) });
    expect(await status(analyst)).toMatchObject({ ...gone, removal: null });
    // The date says it too when the last that the reader wrote was that the stores were silent.
    await seedFunction(pool, { state: "stores_silent", read_at: ago(10) });
    await seedInstallation(pool, ago(5));
    expect(await status(analyst)).toMatchObject({
      ...gone,
      removal: { removed_at: expect.any(String) },
    });
    await seedFunction(pool, { read_at: ago(10) });

    // One that stopped since the start is a fault, and the function goes on when it is back.
    await seedInstallation(pool, null, { startedAt: ago(20) });
    expect(await status(analyst)).toMatchObject({ on: true, state: "stores_silent" });
    // One that is there and has not been able to read since the start says so itself.
    await seedFunction(pool, { state: "stores_silent", read_at: ago(10) });
    await seedInstallation(pool, null, { startedAt: ago(5) });
    expect(await status(analyst)).toMatchObject({ on: true, state: "stores_silent" });
    // The key was emptied and the two containers were left running: they still read and send.
    await seedFunction(pool);
    await seedInstallation(pool, ago(5));
    expect(await status(analyst)).toMatchObject({ on: true, state: "working" });
  });

  test("triage_ac_014 (who turned it): the email of who did is in an admin's answer alone, and an analyst's says when", async () => {
    await seedSwitch(pool, org, admin.userId);
    const at = expect.stringMatching(/^\d{4}-.*Z$/);
    expect((await status(admin)).switched).toEqual({ on: true, at, by: admin.email });
    const res = await request(app, analyst, "GET", "/v1/ai");
    expect((res.json() as { switched: unknown }).switched).toEqual({ on: true, at, by: null });
    expect(res.body).not.toContain(admin.email);
  });

  test("triage_ac_014 (the counts): the last 7 days of this org by reason, events and not texts, and none past its end", async () => {
    const agentId = await seedAgent(pool, { orgId: org });
    const other = await seedAgent(pool, { orgId: org });
    const recent = "now() - interval '167 hours'";
    const old = "now() - interval '169 hours'";
    for (const reason of ["cut", "cut", "unavailable"]) {
      await seedMark(pool, { orgId: org, agentId, reason, arrivedAt: recent });
    }
    await seedMark(pool, { orgId: org, agentId, reason: "too_long", arrivedAt: old });
    const refused = await seedText(pool, {
      orgId: org,
      agentId,
      state: "not_rated",
      reason: "bad_answer",
    });
    await seedMark(pool, { orgId: org, agentId: other, textId: refused.textId });
    const waiting = await seedText(pool, { orgId: org, agentId, state: "waiting" });
    await seedMark(pool, { orgId: org, agentId: other, textId: waiting.textId });
    await seedText(pool, { orgId: org, agentId, rating: "low" });
    const stranger = `${org}-other`;
    const theirs = await seedAgent(pool, { orgId: stranger });
    await seedMark(pool, { orgId: stranger, agentId: theirs, reason: "cut" });

    expect(await status(analyst)).toMatchObject({
      waiting: 2,
      not_rated: { bad_answer: 2, cut: 2, unavailable: 1 },
    });

    const counts = (id: string, as = analyst) => request(app, as, "GET", `/v1/agents/${id}/ai`);
    expect((await counts(agentId)).json()).toEqual({
      days: 7,
      total: 4,
      not_rated: { bad_answer: 1, cut: 2, unavailable: 1 },
    });
    expect((await counts(other)).json()).toEqual({
      days: 7,
      total: 1,
      not_rated: { bad_answer: 1 },
    });
    const quiet = await seedAgent(pool, { orgId: org });
    expect((await counts(quiet)).json()).toEqual({ days: 7, total: 0, not_rated: {} });
    for (const id of [theirs, globalThis.crypto.randomUUID(), "not-an-id"]) {
      const res = await counts(id);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
  });

  test("triage_ac_015 (no route gives a row past its end): with a period of 3 days, what is older is in no count and has no mark, deleted or not", async () => {
    const agentId = await seedAgent(pool, { orgId: org });
    await seedInstallation(pool, null, { processDays: 3 });
    const before = "now() - interval '71 hours'";
    const past = "now() - interval '73 hours'";
    const events: string[] = [];
    for (const arrivedAt of [before, past]) {
      events.push(await seedMark(pool, { orgId: org, agentId, reason: "cut", arrivedAt }));
      const t = await seedText(pool, { orgId: org, agentId, state: "not_rated", arrivedAt });
      const w = await seedText(pool, { orgId: org, agentId, state: "waiting", arrivedAt });
      events.push(t.eventId, w.eventId);
    }
    expect(await status(analyst)).toMatchObject({
      waiting: 1,
      not_rated: { bad_answer: 1, cut: 1 },
    });
    const counts = await request(app, analyst, "GET", `/v1/agents/${agentId}/ai`);
    expect(counts.json()).toMatchObject({ total: 2, not_rated: { bad_answer: 1, cut: 1 } });
    const pairs = events.map((id) => `${agentId}.${id}`).join(",");
    const marks = await request(app, analyst, "GET", `/v1/ai/marks?pairs=${pairs}`);
    expect(
      (marks.json() as { marks: { event_id: string }[] }).marks.map((m) => m.event_id),
    ).toEqual(events.slice(0, 3));
  });

  test("triage_ac_023 (the removed key's day): the day of the deletion while the date runs, and no counts once it has passed", async () => {
    const agentId = await seedAgent(pool, { orgId: org });
    await seedMark(pool, { orgId: org, agentId, reason: "cut" });
    await seedInstallation(pool, "now() - interval '29 days'");
    const r = await pool.query<{ removed: Date; day: string }>(
      `SELECT key_removed_at AS removed,
              to_char((key_removed_at AT TIME ZONE 'UTC')::date + 30, 'YYYY-MM-DD') AS day
         FROM ai.installation`,
    );
    expect(await status(analyst)).toMatchObject({
      removal: { removed_at: r.rows[0]?.removed.toISOString(), deleted_on: r.rows[0]?.day },
      not_rated: { cut: 1 },
    });
    await seedInstallation(pool, "now() - interval '31 days'");
    expect(await status(analyst)).toMatchObject({ removal: null, not_rated: {} });
  });

  /** A day's check as the reader writes it: `changed` counts against the reference before it. */
  const check = (
    day: number,
    c: { answered?: string; changed?: number; reference?: boolean; address?: string },
  ) =>
    pool.query(
      `INSERT INTO ai.daily_checks
         (function, address, model, day, answered_by, ratings, is_reference, changed, created_at)
       VALUES ('triage', $1, $2, '2026-12-01'::date + $3::int, $4, '{}', $5, $6,
               '2026-12-01T06:00:00Z'::timestamptz + make_interval(days => $3::int))`,
      [
        c.address ?? RECIPIENT.address,
        RECIPIENT.model,
        day,
        c.answered ?? "model-a-1",
        c.reference ?? false,
        c.changed ?? 0,
      ],
    );
  const since = async () => (await status(analyst)).model_changed_since;

  test("triage_ac_014 (the model has changed): since the first of the last checks that differ from the reference", async () => {
    await check(0, { reference: true });
    await check(1, { changed: 1 });
    await check(1, { changed: 9, address: "https://other.invalid/" });
    expect(await since()).toBeNull();
    await check(2, { changed: 2 });
    await check(3, { answered: "model-a-2" });
    expect(await since()).toBe("2026-12-03T06:00:00.000Z");
    await check(4, {});
    expect(await since()).toBeNull();
    await check(5, { answered: "model-a-2" });
    expect(await since()).toBe("2026-12-06T06:00:00.000Z");
    // An admin's new key takes a new reference, and with it the change that the page said.
    await check(6, { answered: "model-a-2", reference: true });
    expect(await since()).toBeNull();
    await check(7, { answered: "model-a-2" });
    expect(await since()).toBeNull();
  });

  test("triage_ac_014 (the model has changed under a new key): since the run that shows it first, though that run is the new reference", async () => {
    await check(0, { reference: true });
    await check(1, {});
    // The admin of another org turned it on after that: the next run is the reference, and the
    // reader still compares it with the one before and sends its notice (§Operational §8).
    await check(2, { changed: 5, reference: true });
    expect(await since()).toBe("2026-12-03T06:00:00.000Z");
    await check(3, {});
    expect(await since()).toBe("2026-12-03T06:00:00.000Z");
    // Confirmed again, it is the model that was confirmed.
    await check(4, { reference: true });
    expect(await since()).toBeNull();
    await check(5, { answered: "model-a-2", reference: true });
    expect(await since()).toBe("2026-12-06T06:00:00.000Z");
  });
});
