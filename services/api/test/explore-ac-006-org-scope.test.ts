import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type ExplorerApp,
  HOUR,
  MINUTE,
  chTime,
  explorerApp,
  get,
  idsOf,
  insertEvents,
  isoAt,
  session,
} from "./helpers/explorer.js";

// explore_ac_006 — SPEC-032 §Operational §3 and §Security considerations: the org is the
// session's. Another org's events appear on neither route, whatever the filters name, and another
// org's agent answers an empty page, as an agent with no event does.

const SUFFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `explore-006-${SUFFIX}`;
const OTHER = `explore-006-other-${SUFFIX}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const MINE = globalThis.crypto.randomUUID();
const THEIRS = globalThis.crypto.randomUUID();
const mine = [globalThis.crypto.randomUUID(), globalThis.crypto.randomUUID()];
const theirs = [globalThis.crypto.randomUUID(), globalThis.crypto.randomUUID()];

let config: Config;
let h: ExplorerApp;
let token: string;

beforeAll(async () => {
  config = inject("apiConfig");
  const row = (eventId: string, agentId: string, orgId: string, minutes: number) => ({
    eventId,
    agentId,
    orgId,
    time: chTime(isoAt(FROM, minutes * MINUTE)),
    classUid: 1007,
    processUid: "shared-uid",
    imageFileName: "C:\\Windows\\System32\\cmd.exe",
  });
  await insertEvents(config, [
    row(mine[0] as string, MINE, ORG, 1),
    row(mine[1] as string, MINE, ORG, 2),
    row(theirs[0] as string, THEIRS, OTHER, 3),
    row(theirs[1] as string, THEIRS, OTHER, 4),
  ]);
  h = await explorerApp(config);
  ({ token } = await session(config, "admin", ORG));
});

afterAll(async () => {
  await h?.close();
});

test("the search answers the session's org alone, whatever the filters", async () => {
  const filters: Record<string, string>[] = [
    {},
    { image: "cmd.exe" },
    { process_uid: "shared-uid" },
  ];
  for (const params of filters) {
    const res = await get(h.app, token, "/v1/events", { from: FROM, to: TO, ...params });
    expect(res.statusCode).toBe(200);
    expect(idsOf(res.json()).sort()).toEqual([...mine].sort());
  }
});

test("another org's agent answers an empty page on either route", async () => {
  const search = await get(h.app, token, "/v1/events", { from: FROM, to: TO, agent_id: THEIRS });
  expect(search.statusCode).toBe(200);
  expect(search.json()).toEqual({ items: [], next_cursor: null });
  const timeline = await get(h.app, token, "/v1/events/timeline", {
    from: FROM,
    to: TO,
    agent_id: THEIRS,
  });
  expect(timeline.statusCode).toBe(200);
  expect(timeline.json()).toEqual({ items: [], next_cursor: null });
});

test("an agent with no event answers the same empty page, and the org's own agent its rows", async () => {
  const none = await get(h.app, token, "/v1/events/timeline", {
    from: FROM,
    to: TO,
    agent_id: globalThis.crypto.randomUUID(),
  });
  expect(none.json()).toEqual({ items: [], next_cursor: null });
  const own = await get(h.app, token, "/v1/events/timeline", {
    from: FROM,
    to: TO,
    agent_id: MINE,
  });
  expect(idsOf(own.json())).toEqual(mine);
});
