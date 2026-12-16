import { request } from "node:http";
import type { AddressInfo } from "node:net";
import { Redis } from "ioredis";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import {
  type ExplorerApp,
  HOUR,
  eventRowsOf,
  explorerApp,
  get,
  isoAt,
  queryString,
  session,
  startStandIn,
} from "./helpers/explorer.js";

// explore_ac_009 — SPEC-032 §Data contracts §6 and §Operational §2, step 4: a user's 61st search
// within a minute answers `429 rate_limited`; a request refused with 400 or 403 does not count. With
// a ClickHouse that holds its answers, a user's third search in flight answers `429 busy`, and so
// does the api's fifth across users; neither writes an `events.*` row nor reaches ClickHouse; a
// slot frees when its query ends, not when its client disconnects.

const ORG = `explore-009-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const RANGE = { from: FROM, to: TO };

let config: Config;
let quick: ExplorerApp;
let held: ExplorerApp;
let heldUrl: string;
let standIn: Awaited<ReturnType<typeof startStandIn>>;
let release: () => void = () => {};
let gate: Promise<void> = Promise.resolve();

/** Hold the stand-in's answers until `release` is called. */
function hold(): void {
  gate = new Promise<void>((resolve) => {
    release = resolve;
  });
}

beforeAll(async () => {
  config = inject("apiConfig");
  quick = await explorerApp(config);
  standIn = await startStandIn(async () => {
    await gate;
    return { status: 200, body: "" };
  });
  held = await explorerApp(config, {
    over: {
      ch: createClickHouseReader({ ...config, API_CH_URL: standIn.url }, pino({ level: "silent" })),
    },
  });
  await held.app.listen({ host: "127.0.0.1", port: 0 });
  heldUrl = `http://127.0.0.1:${(held.app.server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  release();
  await quick?.close();
  await held?.close();
  await standIn?.close();
});

/** A search sent over a socket, which `abort` ends before its answer. */
function sent(token: string): { answer: Promise<number>; abort: () => void } {
  const req = request(`${heldUrl}/v1/events?${queryString(RANGE)}`, {
    headers: { cookie: `cgsess=${token}` },
  });
  const answer = new Promise<number>((resolve) => {
    req.on("response", (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", () => resolve(0));
  });
  req.end();
  return { answer, abort: () => req.destroy() };
}

/** Wait until the stand-in has received `n` queries. */
async function received(n: number): Promise<void> {
  const begun = Date.now();
  while (standIn.queries() < n) {
    if (Date.now() - begun > 10_000) throw new Error(`the stand-in received ${standIn.queries()}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

async function clearCounter(userId: string): Promise<void> {
  const redis = new Redis(config.API_REDIS_URL);
  try {
    await redis.del(`rl:search:${userId}`);
  } finally {
    await redis.quit();
  }
}

test("a user's 61st search within a minute answers 429 rate_limited; 400s and 403s do not count", async () => {
  const { token, userId } = await session(config, "viewer", ORG);
  for (let i = 0; i < 5; i++) {
    expect((await get(quick.app, token, "/v1/events", { ...RANGE, limit: "0" })).statusCode).toBe(
      400,
    );
    expect(
      (await get(quick.app, token, "/v1/events", { ...RANGE, user_name: "x" })).statusCode,
    ).toBe(403);
  }
  for (let i = 0; i < 60; i++) {
    const path = i % 2 === 0 ? "/v1/events" : "/v1/events/timeline";
    const res = await get(quick.app, token, path, { ...RANGE, agent_id: AGENT });
    expect(res.statusCode, `search ${i + 1}`).toBe(200);
  }
  const over = await get(quick.app, token, "/v1/events", RANGE);
  expect(over.statusCode).toBe(429);
  expect(over.json()).toEqual({ error: "rate_limited" });
  expect(over.headers["cache-control"]).toBe("no-store");
  expect(await eventRowsOf(config, userId)).toHaveLength(60);
  // The counter is the api's own, under its prefix.
  const redis = new Redis(config.API_REDIS_URL);
  try {
    expect(Number(await redis.get(`rl:search:${userId}`))).toBe(61);
    expect(await redis.ttl(`rl:search:${userId}`)).toBeGreaterThan(0);
  } finally {
    await redis.quit();
  }
});

test("a user's third search in flight answers 429 busy, the api's fifth across users too, and neither queries", async () => {
  hold();
  const a = await session(config, "analyst", ORG);
  const b = await session(config, "analyst", ORG);
  const c = await session(config, "viewer", ORG);
  const start = standIn.queries();
  const first = [sent(a.token), sent(a.token)];
  await received(start + 2);

  const third = await get(held.app, a.token, "/v1/events", RANGE);
  expect(third.statusCode).toBe(429);
  expect(third.json()).toEqual({ error: "busy" });

  const fromB = [sent(b.token), sent(b.token)];
  await received(start + 4);
  const fifth = await get(held.app, c.token, "/v1/events/timeline", { ...RANGE, agent_id: AGENT });
  expect(fifth.statusCode).toBe(429);
  expect(fifth.json()).toEqual({ error: "busy" });

  expect(standIn.queries()).toBe(start + 4);
  expect(await eventRowsOf(config, a.userId)).toHaveLength(2);
  expect(await eventRowsOf(config, c.userId)).toEqual([]);

  release();
  expect(await Promise.all([...first, ...fromB].map((s) => s.answer))).toEqual([
    200, 200, 200, 200,
  ]);
  const after = await get(held.app, c.token, "/v1/events", RANGE);
  expect(after.statusCode).toBe(200);
  await clearCounter(a.userId);
});

test("a slot frees when its query ends, not when its client disconnects", async () => {
  hold();
  const a = await session(config, "admin", ORG);
  const start = standIn.queries();
  const gone = [sent(a.token), sent(a.token)];
  await received(start + 2);
  for (const s of gone) s.abort();
  await new Promise((r) => setTimeout(r, 300));

  // The two queries still run: the user's slots are still held.
  const busy = await get(held.app, a.token, "/v1/events", RANGE);
  expect(busy.statusCode).toBe(429);
  expect(busy.json()).toEqual({ error: "busy" });

  // Their queries end: the stand-in answers them, and the slots free.
  const answered = standIn.answered();
  release();
  const begun = Date.now();
  while (standIn.answered() < answered + 2 && Date.now() - begun < 10_000) {
    await new Promise((r) => setTimeout(r, 20));
  }
  let res = await get(held.app, a.token, "/v1/events", RANGE);
  for (let i = 0; i < 20 && res.statusCode === 429; i++) {
    await new Promise((r) => setTimeout(r, 50));
    res = await get(held.app, a.token, "/v1/events", RANGE);
  }
  expect(res.statusCode).toBe(200);
  expect(standIn.queries()).toBe(start + 3);
  expect(await eventRowsOf(config, a.userId)).toHaveLength(3);
});
