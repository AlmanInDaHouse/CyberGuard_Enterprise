import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { advanceCursor, getCursor, readNewEvents } from "../src/detect/read-model.js";
import type {
  DetectConfig,
  NormalizedNetworkEvent,
  NormalizedProcessEvent,
} from "../src/detect/types.js";
import { type InsertCgesEventRow, insertCgesEvents, insertNetworkEvents } from "./helpers/db.js";
import { detectConfig, spiedStores } from "./helpers/detect.js";

// SPEC-034 corr_ac_001 — the process of a connection (§Data contracts §1). A connection with a
// uid resolves to the Launch of its agent, pid and uid inside the look-back, its image and its
// process name; with a uid no Launch of its pid carries (its pid's latest Launch among them, a
// pid with one Launch and one with two), or without a uid, or with its Launch past the
// look-back, to none. Where a pid has two Launches, each uid resolves to its own, the older
// one's included: the uid names the process (§1, Resolution; Decision record 3), not the pid's
// latest Launch. The resolution rides SPEC-016's Launches query: a batch of
// children and connections sends one Launches and one Terminates query, a batch of connections
// alone one Launches query. Exercised on readNewEvents, each test in an org of its own.

// Debt #3: the orgs this file writes carry a prefix of its own run.
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const CERTUTIL = "C:\\Windows\\System32\\certutil.exe";
const PYTHON = "C:\\Python312\\python.exe";
const RUNDLL32 = "C:\\Windows\\System32\\rundll32.exe";
const MSTSC = "C:\\Windows\\System32\\mstsc.exe";
const WINWORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const LAUNCH_TIME = "2026-12-10 10:00:00.000000000";

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** A process_uid in ADR-0011 §6's form. */
const uidOf = (agent: string, pid: number, tag: string) => `${agent}:${pid}:${tag}`;

/** A Launch of `pid` for `agent` in `org`. */
function launch(
  org: string,
  agent: string,
  pid: number,
  uid: string,
  image: string,
  time = LAUNCH_TIME,
): InsertCgesEventRow {
  return {
    agentId: agent,
    orgId: org,
    eventId: globalThis.crypto.randomUUID(),
    activityId: 1,
    processPid: pid,
    processUid: uid,
    processName: image.slice(image.lastIndexOf("\\") + 1),
    imageFileName: image,
    time,
  };
}

/** An outbound connection of `pid` with `uid` ('' for none) at `time`. */
async function connect(
  org: string,
  agent: string,
  pid: number,
  uid: string,
  time: string,
): Promise<string> {
  const eventId = globalThis.crypto.randomUUID();
  await insertNetworkEvents(config, [
    {
      agentId: agent,
      orgId: org,
      eventId,
      processPid: pid,
      processUid: uid,
      srcIp: "10.0.0.20",
      srcPort: 50_123,
      dstIp: "203.0.113.80",
      dstPort: 443,
      direction: "outbound",
      time,
    },
  ]);
  return eventId;
}

/** Read and pass every row stored so far, so that the next batch holds what follows alone. */
async function drain(cfg: DetectConfig): Promise<void> {
  for (;;) {
    const { events, cursor } = await readNewEvents(cfg, await getCursor(cfg), 1000);
    if (cursor !== null) await advanceCursor(cfg, cursor);
    if (events.length < 1000) break;
  }
}

/** The Launches and the Terminates queries among `queries`, by their filter and activity. */
function parentQueries(queries: readonly string[]): { launches: number; terminates: number } {
  const pairs = queries.filter((q) => q.includes("(agent_id, process_pid) IN"));
  return {
    launches: pairs.filter((q) => q.includes("activity_id = 1")).length,
    terminates: pairs.filter((q) => q.includes("activity_id = 2")).length,
  };
}

test("corr_ac_001: a connection resolves to the Launch of its pid and uid, or to none, and a batch of connections alone sends one Launches query", async () => {
  const org = `corr-ac-001-actor-${ID_PREFIX}`;
  const cfg = detectConfig(config, org);
  const agent = globalThis.crypto.randomUUID();
  const certutil = uidOf(agent, 5100, "a");
  const python = uidOf(agent, 5200, "a");
  const rundll32 = uidOf(agent, 5300, "a");
  const mstsc = uidOf(agent, 5400, "a");
  // Pid 5500 has two runs: an older Launch (uid a) and its latest (uid b), both in the look-back.
  const olderRun = uidOf(agent, 5500, "a");
  const latestRun = uidOf(agent, 5500, "b");
  await insertCgesEvents(config, [
    launch(org, agent, 5100, certutil, CERTUTIL),
    launch(org, agent, 5200, python, PYTHON),
    launch(org, agent, 5300, rundll32, RUNDLL32),
    launch(org, agent, 5400, mstsc, MSTSC),
    launch(org, agent, 5500, olderRun, WINWORD),
    launch(org, agent, 5500, latestRun, POWERSHELL, "2026-12-10 10:00:05.000000000"),
  ]);
  await drain(cfg);

  const resolved = await connect(org, agent, 5100, certutil, "2026-12-10 10:00:10.000000000");
  // A uid the pid's latest (and only) Launch does not carry: another run's pid.
  const otherRun = await connect(
    org,
    agent,
    5200,
    uidOf(agent, 5200, "b"),
    "2026-12-10 10:00:11.000000000",
  );
  // No uid: the agent did not dispatch the Launch first, though one of the pid is stored.
  const noUid = await connect(org, agent, 5300, "", "2026-12-10 10:00:12.000000000");
  // Its Launch exactly 24 h before resolves; 24 h 1 s before does not.
  const atLookback = await connect(org, agent, 5400, mstsc, "2026-12-11 10:00:00.000000000");
  const pastLookback = await connect(org, agent, 5400, mstsc, "2026-12-11 10:00:01.000000000");
  // A uid neither Launch of pid 5500 carries, its latest among them: none, not the latest's.
  const neitherRun = await connect(
    org,
    agent,
    5500,
    uidOf(agent, 5500, "c"),
    "2026-12-10 10:00:13.000000000",
  );
  // The latest Launch's uid resolves to it; the older Launch's uid to the older Launch, which
  // its pid and uid name (§Data contracts §1, Resolution), not to the pid's latest.
  const ofLatest = await connect(org, agent, 5500, latestRun, "2026-12-10 10:00:14.000000000");
  const ofOlder = await connect(org, agent, 5500, olderRun, "2026-12-10 10:00:15.000000000");

  const spied = spiedStores(config);
  try {
    const { events } = await readNewEvents(
      { ...cfg, stores: spied.stores },
      await getCursor(cfg),
      1000,
    );
    const byId = new Map(
      events
        .filter((e): e is NormalizedNetworkEvent => e.classUid === 4001)
        .map((e) => [e.eventId, e]),
    );
    expect(byId.size).toBe(8);
    expect(byId.get(resolved)?.image).toBe(CERTUTIL);
    expect(byId.get(resolved)?.processName).toBe("certutil.exe");
    expect(byId.get(atLookback)?.image).toBe(MSTSC);
    expect(byId.get(atLookback)?.processName).toBe("mstsc.exe");
    expect(byId.get(ofLatest)?.image).toBe(POWERSHELL);
    expect(byId.get(ofLatest)?.processName).toBe("powershell.exe");
    expect(byId.get(ofOlder)?.image).toBe(WINWORD);
    expect(byId.get(ofOlder)?.processName).toBe("WINWORD.EXE");
    for (const id of [otherRun, noUid, pastLookback, neitherRun]) {
      expect(byId.get(id)?.image, id).toBeNull();
      expect(byId.get(id)?.processName, id).toBeNull();
    }
    // Connections alone: the Launches query, no Terminates query.
    expect(parentQueries(spied.queries)).toEqual({ launches: 1, terminates: 0 });
  } finally {
    await spied.close();
  }
});

test("corr_ac_001: a batch of children and connections sends one Launches and one Terminates query, and each resolves", async () => {
  const org = `corr-ac-001-both-${ID_PREFIX}`;
  const cfg = detectConfig(config, org);
  const agent = globalThis.crypto.randomUUID();
  const winword = uidOf(agent, 6100, "a");
  const rundll32 = uidOf(agent, 6200, "a");
  await insertCgesEvents(config, [
    launch(org, agent, 6100, winword, WINWORD),
    launch(org, agent, 6200, rundll32, RUNDLL32),
  ]);
  await drain(cfg);

  const childId = globalThis.crypto.randomUUID();
  await insertCgesEvents(config, [
    {
      agentId: agent,
      orgId: org,
      eventId: childId,
      activityId: 1,
      processPid: 6104,
      processUid: uidOf(agent, 6104, "a"),
      processName: "powershell.exe",
      imageFileName: POWERSHELL,
      processParentPid: 6100,
      time: "2026-12-10 10:01:00.000000000",
    },
  ]);
  const connectionId = await connect(org, agent, 6200, rundll32, "2026-12-10 10:01:01.000000000");

  const spied = spiedStores(config);
  try {
    const { events } = await readNewEvents(
      { ...cfg, stores: spied.stores },
      await getCursor(cfg),
      1000,
    );
    const child = events.find(
      (e): e is NormalizedProcessEvent => e.classUid === 1007 && e.eventId === childId,
    );
    const connection = events.find(
      (e): e is NormalizedNetworkEvent => e.classUid === 4001 && e.eventId === connectionId,
    );
    expect(child?.parentImage).toBe(WINWORD);
    expect(connection?.image).toBe(RUNDLL32);
    expect(connection?.processName).toBe("rundll32.exe");
    expect(parentQueries(spied.queries)).toEqual({ launches: 1, terminates: 1 });
  } finally {
    await spied.close();
  }
});
