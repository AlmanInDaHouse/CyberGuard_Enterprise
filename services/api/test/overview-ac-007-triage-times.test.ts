import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import {
  getAs,
  seedAgent,
  seedIncident,
  seedStatusChange,
  sessionOf,
  suitePool,
} from "./helpers/overview.js";

// overview_ac_007 — SPEC-033 §Operational §2: the time to acknowledge, from an incident's creation
// to its first status change away from `open`, and the time to close, to its latest change to
// `resolved` or `false_positive`. Incidents seeded with known creation and history times give
// the exact mean and median; an incident acknowledged then closed counts once in each; one
// reopened then closed again counts its latest close; one never triaged is pending in both; one
// closed with no history row is `unrecorded` in both and pending in neither; an incident created
// outside the period is in neither; with no incident, the means and medians are `null`.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-007-${PREFIX}`;
const EMPTY_ORG = `overview-007-empty-${PREFIX}`;
const DAY = "2026-11-20";

interface Times {
  incidents: number;
  mean_seconds: number | null;
  median_seconds: number | null;
  pending: number;
  unrecorded: number;
}

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;

async function times(org: string): Promise<{ ack: Times; close: Times }> {
  const res = await getAs(
    app,
    await sessionOf(config, org, "analyst"),
    `/v1/overview?from=${DAY}&to=${DAY}`,
  );
  expect(res.statusCode, res.body).toBe(200);
  const body = res.json() as { incidents: { time_to_acknowledge: Times; time_to_close: Times } };
  return { ack: body.incidents.time_to_acknowledge, close: body.incidents.time_to_close };
}

/** `HH:MM:SS` of the period's day, as an ISO time. */
const t = (clock: string) => `${DAY}T${clock}.000Z`;

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  const agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()" });
  const incident = (createdAt: string, status: string) =>
    seedIncident(pool, { orgId: ORG, agentId: agent, createdAt, status });
  const change = (id: string, from: string, to: string, at: string) =>
    seedStatusChange(pool, ORG, id, from, to, at);

  // A: acknowledged after 100 s, resolved after 1000 s.
  const a = await incident(t("01:00:00"), "resolved");
  await change(a, "open", "acknowledged", t("01:01:40"));
  await change(a, "acknowledged", "resolved", t("01:16:40"));
  // B: closed straight from open after 300 s, reopened, closed again after 4000 s.
  const b = await incident(t("02:00:00"), "false_positive");
  await change(b, "open", "false_positive", t("02:05:00"));
  await change(b, "false_positive", "open", t("02:30:00"));
  await change(b, "open", "investigating", t("02:40:00"));
  await change(b, "investigating", "false_positive", t("03:06:40"));
  // C: acknowledged after 1100 s, still open in investigation: pending to close.
  const c = await incident(t("03:00:00"), "investigating");
  await change(c, "open", "acknowledged", t("03:18:20"));
  await change(c, "acknowledged", "investigating", t("03:30:00"));
  // D: never triaged: pending in both.
  await incident(t("04:00:00"), "open");
  // E: closed, with no history row: unrecorded in both.
  await incident(t("05:00:00"), "resolved");
  // F: created the day before, triaged in the period: in neither.
  const f = await incident("2026-11-19T23:00:00.000Z", "resolved");
  await change(f, "open", "resolved", t("00:10:00"));
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_007 — time to acknowledge and to close", () => {
  test("time to acknowledge: the first change away from open, whatever its new value", async () => {
    const { ack } = await times(ORG);
    // A 100, B 300, C 1100: mean 500, median 300.
    expect(ack).toEqual({
      incidents: 3,
      mean_seconds: 500,
      median_seconds: 300,
      pending: 1,
      unrecorded: 1,
    });
  });

  test("time to close: the latest close of an incident closed now", async () => {
    const { close } = await times(ORG);
    // A 1000, B 4000 (its latest close): mean 2500, median 2500.
    expect(close).toEqual({
      incidents: 2,
      mean_seconds: 2500,
      median_seconds: 2500,
      pending: 2,
      unrecorded: 1,
    });
  });

  test("with no incident, the means and medians are null", async () => {
    const empty = {
      incidents: 0,
      mean_seconds: null,
      median_seconds: null,
      pending: 0,
      unrecorded: 0,
    };
    expect(await times(EMPTY_ORG)).toEqual({ ack: empty, close: empty });
  });

  test("a mean and a median are rounded to the nearest second", async () => {
    const org = `${ORG}-round`;
    const agent = await seedAgent(pool, { orgId: org, lastSeen: "now()" });
    const one = await seedIncident(pool, {
      orgId: org,
      agentId: agent,
      createdAt: t("06:00:00"),
      status: "acknowledged",
    });
    const two = await seedIncident(pool, {
      orgId: org,
      agentId: agent,
      createdAt: t("06:00:00"),
      status: "acknowledged",
    });
    await seedStatusChange(pool, org, one, "open", "acknowledged", `${DAY}T06:00:10.200Z`);
    await seedStatusChange(pool, org, two, "open", "acknowledged", `${DAY}T06:00:11.000Z`);
    const { ack } = await times(org);
    // 10.2 and 11: mean and median 10.6, rounded to 11.
    expect(ack).toMatchObject({ incidents: 2, mean_seconds: 11, median_seconds: 11 });
  });
});
