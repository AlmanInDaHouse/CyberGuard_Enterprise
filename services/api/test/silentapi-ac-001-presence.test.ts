import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp } from "./helpers/db.js";
import { suitePool } from "./helpers/overview.js";
import { type Principal, request, signedIn } from "./helpers/response.js";
import { type SilentAgent, seedAgent, seedRaised, seedSilence } from "./helpers/silence.js";

// silentapi_ac_001, the reads — SPEC-036 Amendment 2026-12-25 §5: `GET /v1/agents` and
// `/v1/agents/:id` say each agent's presence, by the database's clock, with 5 minutes between
// `reporting` and `silent`; what kind of computer it is; and the admin's mark. The detail also
// holds the agent's last 20 silences, the latest first, each with its alert and how it ended.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `silentapi-001-presence-${PREFIX}`;
const LONG_AGO = "now() - interval '3 days'";

let config: Config;
let pool: pg.Pool;
let apph: Awaited<ReturnType<typeof buildTestApp>>;
let analyst: Principal;

interface SilenceItem {
  silent_since: string;
  resumed_at: string | null;
  ended: string | null;
  leaving: string | null;
  after_alert: boolean;
  alert_id: string | null;
  incident_id: string | null;
}
interface Item {
  agent_id: string;
  presence: string;
  host_kind: string | null;
  always_on: boolean | null;
}

async function get<T>(url: string): Promise<T> {
  const res = await request(apph.app, analyst, "GET", url);
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as T;
}
const detailOf = (id: string) => get<Item & { silences: SilenceItem[] }>(`/v1/agents/${id}`);

/** The agent's item, the same in the list and, its silences aside, in the detail. */
async function itemOf(a: Omit<SilentAgent, "orgId">): Promise<Item> {
  const id = await seedAgent(pool, { orgId: ORG, ...a });
  const { silences, ...detail } = await detailOf(id);
  expect(silences).toEqual([]);
  const list = await get<{ items: Item[] }>("/v1/agents?limit=200");
  expect(list.items.find((item) => item.agent_id === id)).toEqual(detail);
  return detail;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  apph = await buildTestApp(config);
  analyst = await signedIn(config, ORG);
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("silentapi_ac_001 — an agent's presence", () => {
  test("one that said no goodbye is reporting under 5 minutes, and silent past them", async () => {
    const at = (seconds: number) => itemOf({ lastSeen: `now() - interval '${seconds} seconds'` });
    expect((await at(0)).presence).toBe("reporting");
    expect((await at(280)).presence).toBe("reporting");
    expect((await at(301)).presence).toBe("silent");
    expect((await itemOf({ lastSeen: LONG_AGO })).presence).toBe("silent");
  });

  test("one never heard is never", async () => {
    expect((await itemOf({ lastSeen: null })).presence).toBe("never");
  });

  test.each([
    ["suspend", "asleep"],
    ["shutdown", "shut_down"],
    ["stop", "stopped"],
  ] as const)("one that said %s is %s, from that request on", async (leaving, presence) => {
    for (const lastSeen of ["now()", "now() - interval '6 minutes'", LONG_AGO]) {
      expect((await itemOf({ lastSeen, leaving })).presence).toBe(presence);
    }
  });

  test("the kind of computer and the mark are as stored, each null when nobody said it", async () => {
    expect(await itemOf({})).toMatchObject({ host_kind: null, always_on: null });
    expect(await itemOf({ hostKind: "server", alwaysOn: false })).toMatchObject({
      host_kind: "server",
      always_on: false,
    });
    expect(await itemOf({ hostKind: "workstation", alwaysOn: true })).toMatchObject({
      host_kind: "workstation",
      always_on: true,
    });
  });

  test("what the agent said on leaving is answered as the presence alone", async () => {
    const id = await seedAgent(pool, { orgId: ORG, leaving: "suspend" });
    const res = await request(apph.app, analyst, "GET", `/v1/agents/${id}`);
    for (const absent of ["leaving", "last_silence", "summary_"]) {
      expect(res.body).not.toContain(absent);
    }
  });
});

describe("silentapi_ac_001 — an agent's silences", () => {
  test("each with its two ends, how it ended, what the agent had said, and what it raised", async () => {
    const agentId = await seedAgent(pool, { orgId: ORG, lastSeen: LONG_AGO });
    const raised = await seedRaised(pool, { orgId: ORG, agentId });
    const of = { orgId: ORG, agentId };
    await seedSilence(pool, {
      ...of,
      since: "2026-12-20T10:00:00.123Z",
      until: "2026-12-20T11:00:00.456Z",
      ended: "windows_started",
      raised,
      afterAlert: true,
    });
    await seedSilence(pool, {
      ...of,
      since: "2026-12-21T10:00:00.000Z",
      until: "2026-12-21T10:07:00.000Z",
      ended: "agent_started",
      leaving: "stop",
    });
    await seedSilence(pool, { ...of, since: "2026-12-22T10:00:00.000Z" });
    // Another agent's are not this one's.
    const other = await seedAgent(pool, { orgId: ORG });
    await seedSilence(pool, { orgId: ORG, agentId: other, since: "2026-12-23T10:00:00.000Z" });

    const nothing = { leaving: null, after_alert: false, alert_id: null, incident_id: null };
    expect((await detailOf(agentId)).silences).toEqual([
      { ...nothing, silent_since: "2026-12-22T10:00:00.000Z", resumed_at: null, ended: null },
      {
        ...nothing,
        silent_since: "2026-12-21T10:00:00.000Z",
        resumed_at: "2026-12-21T10:07:00.000Z",
        ended: "agent_started",
        leaving: "stop",
      },
      {
        silent_since: "2026-12-20T10:00:00.123Z",
        resumed_at: "2026-12-20T11:00:00.456Z",
        ended: "windows_started",
        leaving: null,
        after_alert: true,
        alert_id: raised.alertId,
        incident_id: raised.incidentId,
      },
    ]);
  });

  test("the last 20 alone, the latest first; the list holds none", async () => {
    const agentId = await seedAgent(pool, { orgId: ORG, lastSeen: LONG_AGO });
    for (let day = 1; day <= 21; day++) {
      const date = `2026-11-${String(day).padStart(2, "0")}`;
      await seedSilence(pool, {
        orgId: ORG,
        agentId,
        since: `${date}T10:00:00.000Z`,
        until: `${date}T12:00:00.000Z`,
        ended: "reached_again",
      });
    }
    const since = (await detailOf(agentId)).silences.map((s) => s.silent_since);
    expect(since).toHaveLength(20);
    expect(since[0]).toBe("2026-11-21T10:00:00.000Z");
    expect(since.at(-1)).toBe("2026-11-02T10:00:00.000Z");
    expect(since).toEqual([...since].sort().reverse());
    const list = await get<{ items: Record<string, unknown>[] }>("/v1/agents?limit=200");
    expect(list.items.every((item) => !("silences" in item))).toBe(true);
  });
});
