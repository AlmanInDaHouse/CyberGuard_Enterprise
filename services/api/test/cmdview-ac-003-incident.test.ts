import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type CommandLine,
  type LineRow,
  alertCiting,
  incidentLines,
  incidentOf,
  insertLines,
  read,
  uncitingAlert,
} from "./helpers/command-lines.js";
import {
  type ExplorerApp,
  MINUTE,
  chTime,
  explorerApp,
  isoAt,
  session,
} from "./helpers/explorer.js";

// cmdview_ac_003 — SPEC-041 §Data contracts §2: an incident's items are the process starts of the
// drill's answer that the incident's agent sent, in the drill's order, at most 500 of them, and
// `more` says that there were others.

const ORG = `cmdview-003-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const AT = "2026-12-20T10:00:00.000Z";
const AGENT = globalThis.crypto.randomUUID();
const OTHER_AGENT = globalThis.crypto.randomUUID();

let config: Config;
let h: ExplorerApp;
let token: string;

const at = (ms: number) => chTime(isoAt(AT, ms));

beforeAll(async () => {
  config = inject("apiConfig");
  h = await explorerApp(config);
  ({ token } = await session(config, "analyst", ORG));
});

afterAll(async () => {
  await h?.close();
});

async function answered<T>(url: string): Promise<T> {
  const res = await read(h.app, token, url);
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as T;
}

const linesOf = (incidentId: string) =>
  answered<{ items: CommandLine[]; more: boolean }>(incidentLines(incidentId));

test("cmdview_ac_003: the items are the drill's process starts of the incident's agent, in its order", async () => {
  const base = globalThis.crypto.randomUUID();
  const tied = at(5 * MINUTE);
  // At one time, ids whose order as text is not ClickHouse's order of UUIDs.
  const ties = ["0", "f"].map((first, i) => `${first}${base.slice(1, 35)}${i === 0 ? "f" : "0"}`);
  const row = (time: string, r: Partial<LineRow> = {}): LineRow => ({
    eventId: globalThis.crypto.randomUUID(),
    agentId: AGENT,
    orgId: ORG,
    time,
    line: "probe.exe",
    ...r,
  });
  const starts = [
    row(at(0), { line: "probe.exe --first" }),
    ...ties.map((eventId) => row(tied, { eventId })),
    row(at(9 * MINUTE), { unknown: true, line: "" }),
  ];
  const others = [
    row(at(1 * MINUTE), { classUid: 4001 }),
    row(at(2 * MINUTE), { classUid: 3002 }),
    row(at(3 * MINUTE), { activityId: 2 }),
    // Another agent's events with a cited id: one the incident's agent sent too, and one it did not.
    row(at(4 * MINUTE), { agentId: OTHER_AGENT, eventId: starts[0]?.eventId }),
    row(at(6 * MINUTE), { agentId: OTHER_AGENT }),
  ];
  await insertLines(config, [...others, ...starts].toReversed());
  const ids = [...new Set([...starts, ...others].map((r) => r.eventId))];
  // Two alerts, which share an event, at the two ends of the incident.
  const alertIds = [
    await alertCiting(config, {
      orgId: ORG,
      agentId: AGENT,
      sourceEvents: ids.slice(0, 5),
      time: at(0),
    }),
    await alertCiting(config, {
      orgId: ORG,
      agentId: AGENT,
      sourceEvents: ids.slice(4),
      time: at(9 * MINUTE),
    }),
  ];
  const incidentId = await incidentOf(config, { orgId: ORG, agentId: AGENT, alertIds });

  const drill = await answered<{ events: Record<string, unknown>[] }>(
    `/v1/incidents/${incidentId}/events`,
  );
  expect(drill.events).toHaveLength(starts.length + others.length);
  const expected = drill.events
    .filter((e) => e.class_uid === 1007 && e.activity_id === 1 && e.agent_id === AGENT)
    .map((e) => [e.event_id, e.event_time]);
  expect(expected).toEqual(starts.map((r) => [r.eventId, r.time]));

  const { items, more } = await linesOf(incidentId);
  expect(items.map((i) => [i.event_id, i.event_time])).toEqual(expected);
  expect(items.map((i) => i.agent_id)).toEqual(starts.map(() => AGENT));
  expect(items.map((i) => i.state)).toEqual(["line", "line", "line", "unknown"]);
  expect(items[0]?.command_line).toBe("probe.exe --first");
  expect(more).toBe(false);
});

test("cmdview_ac_003: of 500 starts all come, of 501 the first 500, and more says so", async () => {
  const rows: LineRow[] = Array.from({ length: 501 }, (_, i) => ({
    eventId: globalThis.crypto.randomUUID(),
    agentId: AGENT,
    orgId: ORG,
    time: at(20 * MINUTE + i * 1000),
    line: `probe.exe --n ${i}`,
  }));
  await insertLines(config, rows);
  const alertOf = (part: LineRow[]) =>
    alertCiting(config, {
      orgId: ORG,
      agentId: AGENT,
      sourceEvents: part.map((r) => r.eventId),
      time: part[0]?.time ?? "",
    });
  const first = await alertOf(rows.slice(0, 250));
  const second = await alertOf(rows.slice(250, 500));
  const last = await alertOf(rows.slice(500));
  for (const [alertIds, more] of [
    [[first, second], false],
    [[last, second, first], true],
  ] as const) {
    const answer = await linesOf(
      await incidentOf(config, { orgId: ORG, agentId: AGENT, alertIds: [...alertIds] }),
    );
    expect(answer.more).toBe(more);
    expect(answer.items.map((i) => i.command_line)).toEqual(rows.slice(0, 500).map((r) => r.line));
  }
});

test("cmdview_ac_003: an incident whose alerts cite no event answers an empty list; another org's, one that is not there and a malformed id, 404", async () => {
  const cited = { orgId: ORG, agentId: AGENT };
  const none = await uncitingAlert(config, { ...cited, time: at(0) });
  const uncited = await incidentOf(config, { ...cited, alertIds: [none] });
  expect(await linesOf(uncited)).toEqual({ items: [], more: false });
  const incidentId = await incidentOf(config, {
    ...cited,
    alertIds: [globalThis.crypto.randomUUID()],
  });
  expect(await linesOf(incidentId)).toEqual({ items: [], more: false });

  const other = await session(config, "admin", `${ORG}-other`);
  for (const [as, id] of [
    [other.token, incidentId],
    [token, globalThis.crypto.randomUUID()],
    [token, "not-an-id"],
  ] as const) {
    const res = await read(h.app, as, incidentLines(id));
    expect(res.statusCode, id).toBe(404);
    expect(res.json(), id).toEqual({ error: "not_found" });
  }
});
