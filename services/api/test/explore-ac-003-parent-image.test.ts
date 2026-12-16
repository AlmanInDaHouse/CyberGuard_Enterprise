import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type EventRow,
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

// explore_ac_003 — SPEC-032 §Operational §3, the parent: a process row's parent is the latest
// Launch of the same agent whose pid is the row's parent pid, at most a day before the row and
// not after it, and none when that Launch's own Terminate is earlier than the row (SPEC-016
// §Operational §1). `parent_image` matches a child whose parent launched before `from`, within a
// day; not one whose parent launched more than a day before; not one whose parent pid a later
// Launch of another image reused before it; not one whose parent terminated before it.

const ORG = `explore-003-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const A = globalThis.crypto.randomUUID();
const B = globalThis.crypto.randomUUID();
const at = (minutes: number) => chTime(isoAt(FROM, minutes * MINUTE));
const WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";
const NOTEPAD = "C:\\Windows\\System32\\notepad.exe";
const PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

const id = () => globalThis.crypto.randomUUID();
const C = { withinDay: id(), pastDay: id(), reused: id(), terminated: id(), later: id() };

function launch(pid: number, uid: string, image: string, minutes: number, agent = A): EventRow {
  return {
    eventId: id(),
    agentId: agent,
    orgId: ORG,
    time: at(minutes),
    classUid: 1007,
    activityId: 1,
    processPid: pid,
    processUid: uid,
    imageFileName: image,
  };
}

function child(eventId: string, ppid: number, minutes: number): EventRow {
  return {
    eventId,
    agentId: A,
    orgId: ORG,
    time: at(minutes),
    classUid: 1007,
    activityId: 1,
    processPid: 9000 + minutes,
    processUid: `child-${minutes}`,
    processParentPid: ppid,
    imageFileName: PS,
  };
}

function terminate(pid: number, uid: string, minutes: number): EventRow {
  return { ...launch(pid, uid, WORD, minutes), activityId: 2 };
}

const ROWS: EventRow[] = [
  // The parent launched 12 hours before `from`: within a day of its child.
  launch(500, "p-500", WORD, -12 * 60),
  child(C.withinDay, 500, 5),
  // Another agent's Launch of the same pid, nearer the child, is not its parent.
  launch(500, "p-500-b", NOTEPAD, 1, B),
  // The parent launched 25 hours before its child.
  launch(600, "p-600", WORD, -25 * 60 + 10),
  child(C.pastDay, 600, 10),
  // The pid launched as Word, then reused by notepad before the child.
  launch(700, "p-700-word", WORD, -120),
  launch(700, "p-700-notepad", NOTEPAD, -60),
  child(C.reused, 700, 15),
  // The parent terminated before its child.
  launch(800, "p-800", WORD, -30),
  terminate(800, "p-800", 1),
  child(C.terminated, 800, 20),
  // The parent launched inside the range and terminated after its child.
  launch(900, "p-900", WORD, 2),
  child(C.later, 900, 3),
  terminate(900, "p-900", 30),
];

let config: Config;
let h: ExplorerApp;
let token: string;

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(config, ROWS);
  h = await explorerApp(config);
  ({ token } = await session(config, "analyst", ORG));
});

afterAll(async () => {
  await h?.close();
});

async function selected(params: Record<string, string | string[]>): Promise<string[]> {
  const res = await get(h.app, token, "/v1/events", { from: FROM, to: TO, ...params });
  expect(res.statusCode, JSON.stringify(params)).toBe(200);
  return idsOf(res.json()).sort();
}

test("parent_image matches a child whose parent launched before from within a day, and one inside the range", async () => {
  expect(await selected({ parent_image: "winword" })).toEqual([C.withinDay, C.later].sort());
  expect(await selected({ parent_image: "OFFICE16\\WinWord.exe" })).toEqual(
    [C.withinDay, C.later].sort(),
  );
});

test("not a child whose parent launched more than a day before it", async () => {
  expect(await selected({ parent_image: "winword" })).not.toContain(C.pastDay);
});

test("not a child whose parent pid a later Launch of another image reused before it", async () => {
  expect(await selected({ parent_image: "winword" })).not.toContain(C.reused);
  // The reuse is its parent: notepad.
  expect(await selected({ parent_image: "notepad" })).toEqual([C.reused]);
});

test("not a child whose parent's Terminate is earlier than it", async () => {
  expect(await selected({ parent_image: "winword" })).not.toContain(C.terminated);
});

test("parent_image with another filter, and with another class asked", async () => {
  expect(await selected({ parent_image: "winword", image: "powershell" })).toEqual(
    [C.withinDay, C.later].sort(),
  );
  expect(await selected({ parent_image: "winword", agent_id: B })).toEqual([]);
  expect(await selected({ parent_image: "winword", class_uid: "4001" })).toEqual([]);
});
