import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type LineRow, eventLine, insertLines, read, readingsOf } from "./helpers/command-lines.js";
import {
  type ExplorerApp,
  chTime,
  counted,
  explorerApp,
  get,
  isoAt,
  session,
} from "./helpers/explorer.js";

// cmdview_ac_004 — SPEC-041 §Data contracts §2 and §3: one event's line, by its agent, its id and
// its time, as an explorer's row writes them. Anything else that is asked is refused before a query.

const ORG = `cmdview-004-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const AT = "2026-12-20T10:00:00.000Z";
const TIME = chTime(AT, "123456");
const AGENT = globalThis.crypto.randomUUID();
const OTHER_AGENT = globalThis.crypto.randomUUID();

let config: Config;
let h: ExplorerApp;
let queries: () => number;
let token: string;

beforeAll(async () => {
  config = inject("apiConfig");
  h = await explorerApp(config, {
    over: (s) => {
      const c = counted(s.ch);
      queries = c.count;
      return { ch: c.ch };
    },
  });
  ({ token } = await session(config, "analyst", ORG));
});

afterAll(async () => {
  await h?.close();
});

const row = (r: Partial<LineRow> = {}): LineRow => ({
  eventId: globalThis.crypto.randomUUID(),
  agentId: AGENT,
  orgId: ORG,
  time: TIME,
  line: "probe.exe --one",
  ...r,
});
const ask = (id: string, agent_id: string = AGENT, event_time = TIME, as = token) =>
  read(h.app, as, eventLine(id, { agent_id, event_time }));

test("cmdview_ac_004: the event an explorer's row names answers its line and its markers", async () => {
  const event = row({ redacted: true, truncated: true });
  await insertLines(config, [event]);
  const range = { from: isoAt(AT, 0), to: isoAt(AT, 1000), agent_id: AGENT };
  const page = await get(h.app, token, "/v1/events", range);
  const [shown] = (page.json() as { items: Record<string, string>[] }).items;
  expect(shown?.event_id).toBe(event.eventId);
  const res = await ask(String(shown?.event_id), shown?.agent_id, shown?.event_time);
  expect(res.statusCode, res.body).toBe(200);
  expect(res.json()).toEqual({
    agent_id: AGENT,
    event_id: event.eventId,
    event_time: TIME,
    state: "line",
    command_line: "probe.exe --one",
    redacted: true,
    possibly_truncated: true,
  });
  // A UUID in capitals is the same one.
  expect((await ask(event.eventId.toUpperCase(), AGENT.toUpperCase())).json()).toEqual(res.json());
});

test("cmdview_ac_004: an unknown line and an empty one answer their state", async () => {
  const unknown = row({ line: "", unknown: true });
  const empty = row({ line: "" });
  await insertLines(config, [unknown, empty]);
  for (const [event, state] of [
    [unknown, "unknown"],
    [empty, "empty"],
  ] as const) {
    const res = await ask(event.eventId);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ event_id: event.eventId, state, command_line: null });
  }
});

test("cmdview_ac_004: another agent, another time, another org, a connection, an end and an event that is not there answer 404", async () => {
  const start = row();
  const connection = row({ classUid: 4001 });
  const end = row({ activityId: 2 });
  await insertLines(config, [start, connection, end]);
  expect((await ask(start.eventId)).statusCode).toBe(200);
  const other = await session(config, "admin", `${ORG}-other`);
  const refused: [what: string, res: ReturnType<typeof ask>][] = [
    ["another agent", ask(start.eventId, OTHER_AGENT)],
    ["a nanosecond later", ask(start.eventId, AGENT, chTime(AT, "123457"))],
    ["a nanosecond before", ask(start.eventId, AGENT, chTime(AT, "123455"))],
    ["another org", ask(start.eventId, AGENT, TIME, other.token)],
    ["a connection", ask(connection.eventId)],
    ["an end", ask(end.eventId)],
    ["no such event", ask(globalThis.crypto.randomUUID())],
    ["a malformed id", ask("not-an-id")],
  ];
  for (const [what, res] of refused) {
    expect((await res).statusCode, what).toBe(404);
    expect((await res).json(), what).toEqual({ error: "not_found" });
  }
  expect(await readingsOf(config, other.userId)).toEqual([]);
});

test("cmdview_ac_004: an agent that sends another's id at its very time takes that row's place, and neither is asked for the other's line", async () => {
  const mine = row({
    line: "probe.exe --mine",
    columns: { arrived_at: "2026-12-20 10:00:01.000" },
  });
  const theirs = {
    ...mine,
    agentId: OTHER_AGENT,
    line: "probe.exe --theirs",
    columns: { arrived_at: "2026-12-20 10:00:02.000" },
  };
  await insertLines(config, [mine]);
  await insertLines(config, [theirs]);
  expect((await ask(mine.eventId)).statusCode).toBe(404);
  expect((await ask(mine.eventId, OTHER_AGENT)).json()).toMatchObject({
    command_line: "probe.exe --theirs",
  });
});

test("cmdview_ac_004: a malformed, absent, repeated or unknown parameter answers 400 with no query", async () => {
  const event = row();
  await insertLines(config, [event]);
  const good = { agent_id: AGENT, event_time: TIME };
  const bad: [what: string, params: Record<string, string | string[]>][] = [
    ["no parameter", {}],
    ["no agent", { event_time: TIME }],
    ["no time", { agent_id: AGENT }],
    ["an empty agent", { ...good, agent_id: "" }],
    ["an empty time", { ...good, event_time: "" }],
    ["an agent that is no UUID", { ...good, agent_id: "agent" }],
    ["an ISO time", { ...good, event_time: AT }],
    ["a time in milliseconds", { ...good, event_time: TIME.slice(0, 23) }],
    ["a day that does not exist", { ...good, event_time: `2026-02-30${TIME.slice(10)}` }],
    ["a time the column does not hold", { ...good, event_time: `2262-12-01${TIME.slice(10)}` }],
    ["an agent twice", { ...good, agent_id: [AGENT, AGENT] }],
    ["a time twice", { ...good, event_time: [TIME, TIME] }],
    ["an unknown parameter", { ...good, limit: "1" }],
    ["an unknown and empty parameter", { ...good, limit: "" }],
  ];
  const as = await session(config, "analyst", ORG);
  const before = queries();
  for (const [what, params] of bad) {
    const res = await read(h.app, as.token, eventLine(event.eventId, params));
    expect(res.statusCode, what).toBe(400);
    expect(res.json(), what).toEqual({ error: "bad_request" });
  }
  expect(queries()).toBe(before);
  expect(await readingsOf(config, as.userId)).toEqual([]);
});

test("cmdview_ac_004: a line of 1024 units with quotes, line breaks, control and other characters comes back as it is stored", async () => {
  const code = (...points: number[]) => String.fromCodePoint(...points);
  // Every control character, the two separators of JavaScript's own, a mark that reverses the
  // order, one with no width, a letter outside the first plane, and what JSON and SQL escape.
  const odd = [
    ...Array.from({ length: 32 }, (_, i) => code(i)),
    code(0x7f, 0x85, 0xa0, 0x2028, 0x2029, 0x202e, 0x200b, 0xfeff, 0xfffd, 0x1f511),
    `"'\`\\/`,
    "\r\n\t",
    "{a:String} %s <b>&amp;</b>",
  ].join("");
  const line = odd + "u".repeat(1024 - odd.length);
  expect(line).toHaveLength(1024);
  const event = row({ line, truncated: true });
  await insertLines(config, [event]);
  const res = await ask(event.eventId);
  expect(res.statusCode).toBe(200);
  const { command_line } = res.json() as { command_line: string };
  expect(command_line === line).toBe(true);
});
