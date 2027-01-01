import type pg from "pg";
import { afterAll, beforeAll, beforeEach, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import type { HostState } from "../src/schemas.js";
import { enrolledAs } from "./helpers/platform.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { heartbeat } from "./helpers/response.js";
import {
  type SilenceDatabase,
  builtInAlerts,
  emptied,
  hostState,
  minutes,
  scanHarness,
  silenceDatabase,
  silentFor,
} from "./helpers/silence.js";

// SPEC-042 platform_ac_008 (a Linux server that goes silent), part B, §Operational §3: SPEC-036's
// alerts with no change of code. What decides is the kind that the agent says of its computer, in
// the heartbeat of an agent enrolled as `linux`, which the route takes from any platform.

let db: SilenceDatabase;
let config: Config;
let harness: RenewHarness;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "platform_008");
  ({ config, pool } = db);
  harness = await startRenewHarness(config);
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await harness?.close();
  await db?.drop();
});

/** A Linux server heard now, whose last heartbeat says `leaving`, or nothing of it. */
async function linuxServer(leaving?: HostState["leaving"]): Promise<string> {
  const identity = await enrolledAs(harness, config, "linux");
  const answer = await heartbeat(harness, identity, {
    agent: { agent_platform: "linux" },
    status: leaving === undefined ? "online" : "going_offline",
    body: { host_state: hostState({ kind: "server", ...(leaving && { leaving }) }) },
  });
  expect(answer).toEqual({ status: 200, body: { status: "ok" } });
  return identity.agentId;
}

test.each<[string, number, HostState["leaving"], string | null]>([
  ["silent for 14 minutes", 14, undefined, null],
  ["silent for 16 minutes", 16, undefined, "cg.agent_silent"],
  ["that said stop, for 4 minutes", 4, "stop", null],
  ["that said stop, for 6 minutes", 6, "stop", "cg.agent_stopped"],
  ["that said shutdown, for 6 minutes", 6, "shutdown", null],
  ["that said shutdown, for 16 minutes", 16, "shutdown", null],
])("platform_ac_008: a Linux server %s", async (_name, ago, leaving, rule) => {
  const agentId = await linuxServer(leaving);
  await silentFor(pool, agentId, minutes(ago));
  // Three times: a silence is told once.
  const { scan } = scanHarness(pool);
  for (let i = 0; i < 3; i++) await scan();
  expect((await builtInAlerts(pool)).map((a) => [a.agent_id, a.rule_id])).toEqual(
    rule === null ? [] : [[agentId, rule]],
  );
});
