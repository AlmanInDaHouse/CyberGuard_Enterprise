import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { advanceCursor, getCursor, readNewEvents } from "../src/detect/read-model.js";
import { type InsertCgesEventRow, insertCgesEvents } from "./helpers/db.js";
import { detectConfig, processEvents } from "./helpers/detect.js";

// SPEC-016 rules_ac_008 (Amendment 2026-12-06): the two parent queries select by the
// batch's (agent_id, process_parent_pid) pairs. 60 agents each hold a Launch of each of
// 60 pids, so the batch's agents and parent pids cross-match 3600 candidates, whose
// process_uid values (ADR-0011 §6's form, about 60 bytes) carry more than ClickHouse's
// 131 072-byte form field limit; the batch's own pairs are 60. The batch is read whole,
// each child resolves to its own agent's Launch of its parent pid, and the termination
// check still holds. Exercised on readNewEvents directly, in an org of its own.

// Debt #3: the ids this file builds start with a prefix of its own run, so no other
// file's rows in the shared stores can carry them.
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const AGENTS = 60;
const PIDS = 60;
const PARENT_TIME = "2026-09-27 08:00:00.000000000";
const PARENT_NANOS = `${Date.parse("2026-09-27T08:00:00Z")}000000`;
const CHILD_TIME = "2026-09-27 10:00:00.000000000";
const PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

let config: Config;
let seq = 0;

beforeAll(() => {
  config = inject("ingestConfig");
});

function eventId(): string {
  seq += 1;
  return `${ID_PREFIX}-def0-4000-89ab-${String(seq).padStart(12, "0")}`;
}

const parentPid = (j: number) => 8000 + 4 * j;
const parentImage = (i: number, j: number) => `C:\\Apps\\a${i}-p${j}.exe`;
const uidOf = (agent: string, pid: number) => `${agent}:${pid}:${PARENT_NANOS}`;

test("a batch whose agents and parent pids cross-match 3600 Launches resolves by its pairs", async () => {
  const org = "rules-ac-008-pairs";
  const cfg = detectConfig(config, org);
  const agents = Array.from({ length: AGENTS }, () => globalThis.crypto.randomUUID());

  // Each agent's Launch of each pid; agent 0's parent of its child then terminates.
  const parents: InsertCgesEventRow[] = agents.flatMap((agent, i) =>
    Array.from({ length: PIDS }, (_, j) => ({
      agentId: agent,
      orgId: org,
      eventId: eventId(),
      activityId: 1,
      processPid: parentPid(j),
      processUid: uidOf(agent, parentPid(j)),
      processName: `a${i}-p${j}.exe`,
      imageFileName: parentImage(i, j),
      time: PARENT_TIME,
    })),
  );
  const firstAgent = agents[0] ?? "";
  parents.push({
    agentId: firstAgent,
    orgId: org,
    eventId: eventId(),
    activityId: 2,
    processPid: parentPid(0),
    processUid: uidOf(firstAgent, parentPid(0)),
    processName: "a0-p0.exe",
    imageFileName: parentImage(0, 0),
    time: "2026-09-27 09:30:00.000000000",
  });
  const crossMatched = parents.filter((p) => p.activityId === 1);
  expect(crossMatched).toHaveLength(AGENTS * PIDS);
  const uidBytes = crossMatched.reduce((n, p) => n + (p.processUid ?? "").length, 0);
  expect(uidBytes).toBeGreaterThan(131_072);
  await insertCgesEvents(config, parents);

  // Earlier cycles read the parents and move the cursor past them; the next batch holds
  // the children only.
  for (;;) {
    const { events, cursor } = await readNewEvents(cfg, await getCursor(cfg), 1000);
    if (cursor !== null) await advanceCursor(cfg, cursor);
    if (events.length < 1000) break;
  }

  // One child per agent, each with its own agent's parent pid: 60 pairs.
  const children = agents.map((agent, i) => ({
    agentId: agent,
    orgId: org,
    eventId: eventId(),
    activityId: 1,
    processPid: 20_000 + 4 * i,
    processUid: "",
    processName: "powershell.exe",
    imageFileName: PS,
    processParentPid: parentPid(i),
    time: CHILD_TIME,
  }));
  await insertCgesEvents(config, children);

  const { events } = await readNewEvents(cfg, await getCursor(cfg), 1000);
  expect(events).toHaveLength(AGENTS);
  const byId = new Map(processEvents(events).map((e) => [e.eventId, e]));
  for (const [i, child] of children.entries()) {
    const read = byId.get(child.eventId);
    expect(read, `child of agent ${i}`).toBeDefined();
    // Agent 0's parent terminated before its child: not its parent.
    expect(read?.parentImage, `child of agent ${i}`).toBe(i === 0 ? null : parentImage(i, i));
  }
});
