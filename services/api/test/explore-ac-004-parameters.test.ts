import { createClient } from "@clickhouse/client";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { parseSearch } from "../src/explore/params.js";
import {
  DAY,
  type ExplorerApp,
  closedPort,
  eventRowsOf,
  explorerApp,
  get,
  isoAt,
  session,
} from "./helpers/explorer.js";

// explore_ac_004 — SPEC-032 §Data contracts §1, §2, §4 and §6: with ClickHouse stopped, every
// refused parameter answers 400 with the code §4 names, before any store but the session's is
// read, and writes no `events.*` row. A range of exactly 7 days answers 200 once ClickHouse is
// back. ClickHouse "stopped" is a closed port: the api's reader cannot reach it.

const ORG = `explore-004-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, DAY);
const AGENT = globalThis.crypto.randomUUID();
const CTRL = String.fromCharCode(1);
const DEL = String.fromCharCode(0x7f);
const ASTRAL = String.fromCodePoint(0x1f600);

let config: Config;
let stopped: ExplorerApp;
let back: ExplorerApp;
let token: string;
let userId: string;

/** A cursor as base64url of `value`'s JSON text. */
const cursorOf = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

beforeAll(async () => {
  config = inject("apiConfig");
  const port = await closedPort();
  stopped = await explorerApp(config, {
    over: {
      ch: createClient({ url: `http://127.0.0.1:${port}`, request_timeout: 2000 }),
    },
  });
  back = await explorerApp(config);
  ({ token, userId } = await session(config, "admin", ORG));
});

afterAll(async () => {
  await stopped?.close();
  await back?.close();
});

const RANGE = { from: FROM, to: TO };

const SEARCH: [string, Record<string, string | string[]>, string][] = [
  ["from absent", { to: TO }, "range_required"],
  ["to absent", { from: FROM }, "range_required"],
  ["both absent", {}, "range_required"],
  ["from empty", { from: "", to: TO }, "range_required"],
  ["a range of 7 days and 1 ms", { from: FROM, to: isoAt(FROM, 7 * DAY + 1) }, "range_too_wide"],
  ["limit 501", { ...RANGE, limit: "501" }, "page_too_large"],
  ["limit 100000", { ...RANGE, limit: "100000" }, "page_too_large"],
  ["an unknown parameter", { ...RANGE, foo: "1" }, "bad_request"],
  ["an unknown parameter, empty", { ...RANGE, foo: "" }, "bad_request"],
  ["a repeated parameter", { ...RANGE, image: ["a", "b"] }, "bad_request"],
  ["a repeated from", { from: [FROM, FROM], to: TO }, "bad_request"],
  ["a class given twice", { ...RANGE, class_uid: ["1007", "1007"] }, "bad_request"],
  ["another class", { ...RANGE, class_uid: "4002" }, "bad_request"],
  ["a time without milliseconds", { from: "2026-11-03T10:00:00Z", to: TO }, "bad_request"],
  ["a time with an offset", { from: "2026-11-03T10:00:00.000+00:00", to: TO }, "bad_request"],
  ["a time with a space", { from: "2026-11-03 10:00:00.000", to: TO }, "bad_request"],
  ["a time that is no day", { from: "2026-02-30T10:00:00.000Z", to: TO }, "bad_request"],
  [
    "a time before 1970",
    { from: "1969-12-31T23:59:59.999Z", to: "1970-01-01T00:00:01.000Z" },
    "bad_request",
  ],
  [
    "a time after 2261",
    { from: "2261-12-31T23:59:59.999Z", to: "2262-01-01T00:00:00.000Z" },
    "bad_request",
  ],
  ["from equal to to", { from: FROM, to: FROM }, "bad_request"],
  ["from after to", { from: TO, to: FROM }, "bad_request"],
  ["a malformed agent_id", { ...RANGE, agent_id: "not-a-uuid" }, "bad_request"],
  ["an agent_id in braces", { ...RANGE, agent_id: `{${AGENT}}` }, "bad_request"],
  ["an address out of range", { ...RANGE, ip: "10.1.2.300" }, "bad_request"],
  ["an IPv4 prefix of 33", { ...RANGE, ip: "10.0.0.0/33" }, "bad_request"],
  ["an IPv6 prefix of 129", { ...RANGE, ip: "2001:db8::/129" }, "bad_request"],
  ["an address with a zone", { ...RANGE, ip: "fe80::1%eth0" }, "bad_request"],
  ["a name", { ...RANGE, ip: "example.com" }, "bad_request"],
  ["port 0", { ...RANGE, port: "0" }, "bad_request"],
  ["port 65536", { ...RANGE, port: "65536" }, "bad_request"],
  ["port not an integer", { ...RANGE, port: "1.5" }, "bad_request"],
  ["port negative", { ...RANGE, port: "-1" }, "bad_request"],
  ["logon type 256", { ...RANGE, logon_type_id: "256" }, "bad_request"],
  ["logon type not a number", { ...RANGE, logon_type_id: "x" }, "bad_request"],
  ["limit 0", { ...RANGE, limit: "0" }, "bad_request"],
  ["limit not an integer", { ...RANGE, limit: "ten" }, "bad_request"],
  ["a text of 261 code points", { ...RANGE, image: ASTRAL.repeat(261) }, "bad_request"],
  ["a user name of 257 code points", { ...RANGE, user_name: "a".repeat(257) }, "bad_request"],
  ["a process uid of 129 code points", { ...RANGE, process_uid: "u".repeat(129) }, "bad_request"],
  ["a text with a control character", { ...RANGE, image: `cmd${CTRL}.exe` }, "bad_request"],
  ["a text with DEL", { ...RANGE, user_uid: `S-1-5${DEL}` }, "bad_request"],
  ["a cursor that does not decode", { ...RANGE, cursor: "%%%" }, "bad_request"],
  ["a cursor that is not JSON", { ...RANGE, cursor: "bm90IGpzb24" }, "bad_request"],
  [
    "a cursor with another time form",
    { ...RANGE, cursor: cursorOf({ t: FROM, id: AGENT }) },
    "bad_request",
  ],
  [
    "a cursor with another member",
    {
      ...RANGE,
      cursor: cursorOf({ t: "2026-11-03 10:00:00.000000000", id: AGENT, x: 1 }),
    },
    "bad_request",
  ],
  [
    "a cursor whose id is not a UUID",
    { ...RANGE, cursor: cursorOf({ t: "2026-11-03 10:00:00.000000000", id: "nope" }) },
    "bad_request",
  ],
];

test.each(SEARCH)("the search refuses %s", async (_name, params, code) => {
  const res = await get(stopped.app, token, "/v1/events", params);
  expect(res.statusCode).toBe(400);
  expect(res.json()).toEqual({ error: code });
  expect(res.headers["cache-control"]).toBe("no-store");
});

const TIMELINE: [string, Record<string, string | string[]>, string][] = [
  ["agent_id absent", { ...RANGE }, "bad_request"],
  ["from absent", { to: TO, agent_id: AGENT }, "range_required"],
  [
    "a range of 7 days and 1 ms",
    { from: FROM, to: isoAt(FROM, 7 * DAY + 1), agent_id: AGENT },
    "range_too_wide",
  ],
  ["limit 501", { ...RANGE, agent_id: AGENT, limit: "501" }, "page_too_large"],
  ["a filter of the search", { ...RANGE, agent_id: AGENT, image: "cmd" }, "bad_request"],
  ["class_uid", { ...RANGE, agent_id: AGENT, class_uid: "1007" }, "bad_request"],
  ["a malformed agent_id", { ...RANGE, agent_id: "x" }, "bad_request"],
];

test.each(TIMELINE)("the timeline refuses %s", async (_name, params, code) => {
  const res = await get(stopped.app, token, "/v1/events/timeline", params);
  expect(res.statusCode).toBe(400);
  expect(res.json()).toEqual({ error: code });
});

// §1 refuses a text for its length and for U+0000 to U+001F and U+007F alone. A lone surrogate
// is a code point, which no decoded query string carries (Fastify keeps a sequence it cannot
// decode as its percent-encoded text), so the parser is read directly.
test("a text is refused for its length and its control characters alone", () => {
  const lone = String.fromCharCode(0xd800);
  const p = parseSearch({ ...RANGE, image: `a${lone}b`, user_uid: lone });
  expect(p.image).toBe(`a${lone}b`);
  expect(p.userUid).toBe(lone);
});

test("none of the refusals wrote an events.* row", async () => {
  expect(await eventRowsOf(config, userId)).toEqual([]);
});

test("a range of exactly 7 days, and texts at their bounds, answer 200 once ClickHouse is back", async () => {
  const week = { from: FROM, to: isoAt(FROM, 7 * DAY) };
  const search = await get(back.app, token, "/v1/events", {
    ...week,
    image: ASTRAL.repeat(260),
    user_name: "a".repeat(256),
    process_uid: "u".repeat(128),
    limit: "500",
  });
  expect(search.statusCode).toBe(200);
  expect(search.json()).toEqual({ items: [], next_cursor: null });
  const timeline = await get(back.app, token, "/v1/events/timeline", { ...week, agent_id: AGENT });
  expect(timeline.statusCode).toBe(200);
  // An empty parameter is absent.
  const empty = await get(back.app, token, "/v1/events", { ...week, image: "", limit: "" });
  expect(empty.statusCode).toBe(200);
});
