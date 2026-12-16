import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type EventRow,
  type ExplorerApp,
  HOUR,
  chTime,
  explorerApp,
  get,
  insertEvents,
  isoAt,
  session,
} from "./helpers/explorer.js";

// explore_ac_005 — SPEC-032 §Data contracts §3 and §Operational §3, the pages: 1203 events, in
// groups that share a `time` across the page boundaries, page as 500, 500 and 203 rows, newest
// first on the search and oldest first on the timeline, no row repeated or missing, the last
// `next_cursor` null; an event inserted twice appears once.

const ORG = `explore-005-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const EVENTS = 1203;
/** Each time is shared by this many events: in either order, the 500th and the 501st rows share
 *  a group, and so do the 1000th and the 1001st. */
const GROUP = 9;

const ids = Array.from({ length: EVENTS }, () => globalThis.crypto.randomUUID());
const rows: EventRow[] = ids.map((eventId, i) => ({
  eventId,
  agentId: AGENT,
  orgId: ORG,
  // Groups of GROUP events at each second, the nanoseconds past each millisecond set.
  time: chTime(isoAt(FROM, Math.floor(i / GROUP) * 1000), "123456"),
  classUid: [1007, 4001, 3002][i % 3] as number,
  processPid: i,
  imageFileName: `C:\\p\\${i}.exe`,
}));

let config: Config;
let h: ExplorerApp;
let token: string;

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(config, rows);
  // The first event, resent: a second part holds a copy of it.
  await insertEvents(config, [rows[0] as EventRow]);
  h = await explorerApp(config);
  ({ token } = await session(config, "viewer", ORG));
});

afterAll(async () => {
  await h?.close();
});

interface Item {
  event_id: string;
  event_time: string;
}

/** Every page of `path`, by its cursor. */
async function pages(
  path: "/v1/events" | "/v1/events/timeline",
  params: Record<string, string>,
): Promise<{ sizes: number[]; items: Item[]; cursors: (string | null)[] }> {
  const sizes: number[] = [];
  const items: Item[] = [];
  const cursors: (string | null)[] = [];
  let cursor: string | null = null;
  for (let n = 0; n < 10; n++) {
    const res = await get(h.app, token, path, {
      from: FROM,
      to: TO,
      limit: "500",
      ...params,
      ...(cursor === null ? {} : { cursor }),
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { items: Item[]; next_cursor: string | null };
    sizes.push(body.items.length);
    items.push(...body.items);
    cursors.push(body.next_cursor);
    cursor = body.next_cursor;
    if (cursor === null) break;
  }
  return { sizes, items, cursors };
}

function checkOrder(items: Item[], descending: boolean): void {
  for (let i = 1; i < items.length; i++) {
    const [a, b] = [items[i - 1]?.event_time ?? "", items[i]?.event_time ?? ""];
    if (descending) expect(a >= b, `${i}`).toBe(true);
    else expect(a <= b, `${i}`).toBe(true);
  }
}

test("the search pages as 500, 500 and 203, newest first, no row repeated or missing", async () => {
  const { sizes, items, cursors } = await pages("/v1/events", {});
  expect(sizes).toEqual([500, 500, 203]);
  expect(cursors.at(-1)).toBeNull();
  expect(cursors.slice(0, -1).every((c) => typeof c === "string")).toBe(true);
  const seen = items.map((e) => e.event_id);
  expect(new Set(seen).size).toBe(EVENTS);
  expect([...seen].sort()).toEqual([...ids].sort());
  checkOrder(items, true);
  // A group straddles each boundary.
  expect(items[499]?.event_time).toBe(items[500]?.event_time);
  expect(items[999]?.event_time).toBe(items[1000]?.event_time);
});

test("the timeline pages as 500, 500 and 203, oldest first, no row repeated or missing", async () => {
  const { sizes, items, cursors } = await pages("/v1/events/timeline", { agent_id: AGENT });
  expect(sizes).toEqual([500, 500, 203]);
  expect(cursors.at(-1)).toBeNull();
  const seen = items.map((e) => e.event_id);
  expect(new Set(seen).size).toBe(EVENTS);
  expect([...seen].sort()).toEqual([...ids].sort());
  checkOrder(items, false);
  expect(items[499]?.event_time).toBe(items[500]?.event_time);
  expect(items[999]?.event_time).toBe(items[1000]?.event_time);
});

test("an event inserted twice appears once, and the default page is 100", async () => {
  const res = await get(h.app, token, "/v1/events", {
    from: FROM,
    to: isoAt(FROM, 1000),
  });
  expect(res.statusCode).toBe(200);
  const body = res.json() as { items: Item[]; next_cursor: string | null };
  expect(body.items.map((e) => e.event_id).sort()).toEqual(ids.slice(0, GROUP).sort());
  expect(body.next_cursor).toBeNull();
  const full = await get(h.app, token, "/v1/events", { from: FROM, to: TO });
  expect((full.json() as { items: Item[] }).items).toHaveLength(100);
});

test("the cursor is base64url of the last row's time and event id", async () => {
  const res = await get(h.app, token, "/v1/events", { from: FROM, to: TO, limit: "3" });
  const body = res.json() as { items: Item[]; next_cursor: string };
  const last = body.items[2] as Item;
  expect(JSON.parse(Buffer.from(body.next_cursor, "base64url").toString())).toEqual({
    t: last.event_time,
    id: last.event_id,
  });
});
