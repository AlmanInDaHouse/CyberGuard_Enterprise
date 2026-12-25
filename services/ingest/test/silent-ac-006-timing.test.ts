import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test, vi } from "vitest";
import { startIngest } from "../src/server.js";
import { startSilenceScanner } from "../src/silence/scanner.js";
import {
  type AgentFixture,
  type SilenceDatabase,
  bothChannels,
  builtInAlerts,
  emptied,
  insertAgent,
  insertAgents,
  minutes,
  scanHarness,
  silenceDatabase,
} from "./helpers/silence.js";

// silent_ac_006 — SPEC-036 §Operational §1 and §2: when scans run, what each may raise, and how a
// failure and a stop end. The period is read on fake timers with a scan of the test's; the rest on
// Postgres, ingest's clocks the test's.

let db: SilenceDatabase;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "006");
  pool = db.pool;
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await db?.drop();
});

/** Always-on agents silent one by one: 31 seconds apart, no 5 of them within 2 minutes. */
const apart = (n: number): AgentFixture[] =>
  Array.from({ length: n }, (_, i) => ({ ago: minutes(16) + i * 31 }));

describe("silent_ac_006 — the period", () => {
  /** A scan that takes `ms` of the fake clock, and when each began and ended. */
  function timedScan(ms: number) {
    const runs: { from: number; to?: number }[] = [];
    return {
      runs,
      scan: async () => {
        const run: { from: number; to?: number } = { from: Date.now() };
        runs.push(run);
        await new Promise((resolve) => setTimeout(resolve, ms));
        run.to = Date.now();
      },
    };
  }

  beforeEach(() => {
    vi.useFakeTimers({ now: 0 });
    return () => {
      vi.useRealTimers();
    };
  });

  test("scans run from the start, each 60 s after the last one ended, and never overlap", async () => {
    const { runs, scan } = timedScan(90_000);
    const scanner = startSilenceScanner({ intervalMs: 10_000, scan });
    await vi.advanceTimersByTimeAsync(400_000);
    expect(runs).toEqual([
      { from: 0, to: 90_000 },
      { from: 150_000, to: 240_000 },
      { from: 300_000, to: 390_000 },
    ]);
    const stopped = scanner.stop();
    await vi.advanceTimersByTimeAsync(600_000);
    await stopped;
    expect(runs).toHaveLength(3);
  });

  test("a scan that rejects does not end the scanner", async () => {
    let runs = 0;
    const scanner = startSilenceScanner({
      intervalMs: 10_000,
      scan: async () => {
        runs += 1;
        throw new Error("a test's fault");
      },
    });
    await vi.advanceTimersByTimeAsync(180_000);
    expect(runs).toBe(4);
    await scanner.stop();
  });

  test("with INGEST_DETECT_INTERVAL_MS 0, no scan ever runs", async () => {
    const { runs, scan } = timedScan(0);
    const scanner = startSilenceScanner({ intervalMs: 0, scan });
    await vi.advanceTimersByTimeAsync(3_600_000);
    expect(runs).toEqual([]);
    await scanner.stop();
  });

  test("a stop waits for the scan in flight, which is told", async () => {
    let told = false;
    let ended = false;
    const scanner = startSilenceScanner({
      intervalMs: 10_000,
      scan: async (stopped) => {
        await new Promise((resolve) => setTimeout(resolve, 5000));
        told = stopped?.() ?? false;
        ended = true;
      },
    });
    await vi.advanceTimersByTimeAsync(1000);
    let returned = false;
    const stop = scanner.stop().then(() => {
      returned = true;
    });
    await vi.advanceTimersByTimeAsync(3000);
    expect(returned).toBe(false);
    await vi.advanceTimersByTimeAsync(1000);
    await stop;
    expect([told, ended]).toEqual([true, true]);
  });
});

describe("silent_ac_006 — ingest's start and close", () => {
  /** An agent back 10 minutes ago, started again: what a scan raises without waiting for the guard. */
  async function returned(): Promise<void> {
    await insertAgent(pool, { ago: 10 });
    await pool.query(
      `UPDATE agents SET last_silence_since = now() - interval '1 hour',
              last_silence_until = now() - interval '10 minutes',
              last_silence_ended = 'agent_started', last_silence_taken = false`,
    );
  }

  test("ingest scans from its start, and its close ends the scanner", async () => {
    await returned();
    const lines: string[] = [];
    const server = await startIngest(
      { ...db.config, INGEST_DETECT_INTERVAL_MS: 10_000, INGEST_LOG_LEVEL: "info" },
      { appLogStream: { write: (line) => lines.push(line) } },
    );
    try {
      await vi.waitFor(async () => expect(await builtInAlerts(pool)).toHaveLength(1), {
        timeout: 10_000,
      });
    } finally {
      await server.close();
    }
    const logged = lines.map((l) => JSON.parse(l) as { msg: string; level: number });
    expect(logged.filter((l) => l.msg === "agent_silence_resumed")).toEqual([
      expect.objectContaining({ level: 30, ended: "agent_started" }),
    ]);
  });

  test("with INGEST_DETECT_INTERVAL_MS 0 it never does", async () => {
    await returned();
    const server = await startIngest({ ...db.config, INGEST_DETECT_INTERVAL_MS: 0 });
    await new Promise((resolve) => setTimeout(resolve, 1000));
    await server.close();
    expect(await builtInAlerts(pool)).toEqual([]);
  });
});

describe("silent_ac_006 — what a scan raises", () => {
  test("an agent silent at ingest's start is raised by the first scan 15 minutes after it", async () => {
    await insertAgent(pool, { ago: minutes(60) });
    const h = scanHarness(pool, { healthyMs: 0 });
    for (let minute = 0; minute < 15; minute++) {
      await h.scan();
      expect(await builtInAlerts(pool), `${minute} minutes`).toEqual([]);
      h.clock.mono += 60_000;
      h.clock.wall += 60_000;
    }
    await h.scan();
    expect(await builtInAlerts(pool)).toHaveLength(1);
  });

  test("120 silent agents: the 100 most recent, then the other 20", async () => {
    const ids = await insertAgents(pool, apart(120));
    const h = scanHarness(pool);
    await h.scan();
    const raised = async () => (await builtInAlerts(pool)).map((a) => a.agent_id);
    expect(await raised()).toEqual(ids.slice(0, 100));
    await h.scan();
    expect((await raised()).slice(100)).toEqual(ids.slice(100));
    expect(h.lines).toEqual([]);
  });

  test("ingest's clock 30 minutes ahead of the database's changes nothing", async () => {
    const [, silent] = await insertAgents(pool, [{ ago: minutes(14) }, { ago: minutes(16) }]);
    const h = scanHarness(pool);
    h.clock.wall += 30 * 60_000;
    await h.scan();
    expect((await builtInAlerts(pool)).map((a) => a.agent_id)).toEqual([silent]);
  });
});

describe("silent_ac_006 — failures", () => {
  test("Postgres refusing a scan is logged with its code, and the next scan runs", async () => {
    await insertAgent(pool, { ago: minutes(16) });
    const h = scanHarness(pool);
    const refusal = Object.assign(new Error("connect to 10.0.0.7 refused"), {
      code: "ECONNREFUSED",
    });
    const spies = [
      vi.spyOn(pool, "query").mockRejectedValue(refusal as never),
      vi.spyOn(pool, "connect").mockRejectedValue(refusal as never),
    ];
    try {
      await h.scan();
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    expect(h.lines).toEqual([
      {
        level: "error",
        event: "silence_scan_failed",
        fields: expect.objectContaining({ code: "ECONNREFUSED" }),
      },
    ]);
    expect(JSON.stringify(h.lines)).not.toContain("10.0.0.7");
    expect(await builtInAlerts(pool)).toEqual([]);
    // It reset the guard: the scans after it raise once 15 minutes have gone by.
    expect(h.health.healthyMs()).toBe(0);
    h.clock.mono += 15 * 60_000;
    await h.scan();
    expect(await builtInAlerts(pool)).toHaveLength(1);
  });

  /** Refuses, in the database, the silence of each of `agentIds`. */
  async function refuse(agentIds: string[]): Promise<() => Promise<void>> {
    await pool.query(
      `CREATE OR REPLACE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         IF NEW.agent_id = ANY(TG_ARGV::uuid[]) THEN
           RAISE EXCEPTION 'a test''s fault' USING ERRCODE = 'P0042';
         END IF;
         RETURN NEW;
       END $$`,
    );
    await pool.query(
      `CREATE TRIGGER test_refuse BEFORE INSERT ON agent_silences FOR EACH ROW
         EXECUTE FUNCTION test_refuse(${agentIds.map((id) => `'${id}'`).join(", ")})`,
    );
    return async () => {
      await pool.query("DROP TRIGGER test_refuse ON agent_silences");
    };
  }

  test("an agent whose transaction fails in three scans in a row is skipped until a restart", async () => {
    const [poisoned, healthy] = await insertAgents(pool, [
      { ago: minutes(16) },
      { ago: minutes(20) },
    ]);
    const mend = await refuse([poisoned as string]);
    const h = scanHarness(pool);
    const raised = async () => (await builtInAlerts(pool)).map((a) => a.agent_id);
    try {
      await h.scan();
      // Whole or not at all: the alert and the incident went with the refused silence.
      expect(await raised()).toEqual([healthy]);
      for (let i = 0; i < 4; i++) await h.scan();
      expect(h.lines).toEqual([
        ...Array.from({ length: 3 }, () => ({
          level: "error",
          event: "silence_scan_agent_failed",
          fields: { agent_id: poisoned, code: "P0042" },
        })),
        { level: "error", event: "silence_scan_agent_skipped", fields: { agent_id: poisoned } },
      ]);
      // A failure of an agent's is not a failed scan.
      expect(h.health.healthyMs()).toBe(3_600_000);
    } finally {
      await mend();
    }
    await h.scan();
    expect(await raised()).toEqual([healthy]);
    await scanHarness(pool).scan();
    expect(await raised()).toEqual([healthy, poisoned]);
  });

  test("the count starts again with another silence, and with a transaction that succeeds", async () => {
    const agentId = await insertAgent(pool, { ago: minutes(16) });
    const mend = await refuse([agentId]);
    const h = scanHarness(pool);
    try {
      await h.scan();
      await h.scan();
      await pool.query("UPDATE agents SET last_seen = now() - interval '17 minutes'");
      await h.scan();
      await h.scan();
      expect(h.logged("silence_scan_agent_skipped")).toEqual([]);
    } finally {
      await mend();
    }
    await h.scan();
    expect(await builtInAlerts(pool)).toHaveLength(1);
  });

  test("a group whose transaction fails three times is judged agent by agent", async () => {
    const ids = await insertAgents(
      pool,
      Array.from({ length: 6 }, (_, i) => ({ ago: minutes(16) + i })),
    );
    const mend = await refuse([ids[2] as string]);
    const h = scanHarness(pool);
    try {
      await h.scan();
      await h.scan();
      expect(await builtInAlerts(pool)).toEqual([]);
      await h.scan();
      await h.scan();
      expect((await builtInAlerts(pool)).map((a) => a.agent_id).sort()).toEqual(
        ids.filter((id) => id !== ids[2]).sort(),
      );
      expect(h.logged("silence_scan_agent_failed").map((l) => l.fields.agents)).toEqual([
        6,
        6,
        6,
        undefined,
        undefined,
      ]);
    } finally {
      await mend();
    }
  });
});

describe("silent_ac_006 — a group that fails", () => {
  test("its workstations are not grouped again without the first, and the guard stays as it was", async () => {
    await insertAgents(
      pool,
      Array.from({ length: 7 }, (_, i) => ({ kind: "workstation", ago: minutes(16) + i }) as const),
    );
    await pool.query(
      "ALTER TABLE agent_silences ADD CONSTRAINT test_refuse CHECK (org_id <> 'default')",
    );
    const h = scanHarness(pool);
    try {
      for (let i = 0; i < 6; i += 1) await h.scan();
      // Three tries of the 7, and none of a smaller group.
      expect(h.logged("silence_scan_agent_failed").map((l) => l.fields.agents)).toEqual([7, 7, 7]);
      // Their rows, which raise nothing, fail by a step of their own.
      expect(new Set(h.logged("silence_scan_failed").map((l) => l.fields.step))).toEqual(
        new Set(["rows"]),
      );
      expect(h.health.healthyMs()).toBe(3_600_000);
      expect(await builtInAlerts(pool)).toEqual([]);
    } finally {
      await pool.query("ALTER TABLE agent_silences DROP CONSTRAINT test_refuse");
    }
  });
});

describe("silent_ac_006 — a stop", () => {
  test("a stop during a scan of 100 agents ends it with the agent in flight, and starts no other send", async () => {
    await insertAgents(pool, apart(100));
    let stop: Promise<void> | undefined;
    const sent = bothChannels({
      onSend: async () => {
        stop ??= scanner.stop();
        await new Promise((resolve) => setTimeout(resolve, 200));
      },
    });
    const h = scanHarness(pool, { notify: sent.notify });
    const scanner = startSilenceScanner({ intervalMs: 10_000, scan: h.scan });
    await vi.waitFor(() => expect(stop).toBeDefined(), { timeout: 10_000 });
    await stop;
    // The agent in flight has its rows and its send; the others wait for the next start.
    expect(sent.emails).toHaveLength(1);
    expect(sent.posts).toHaveLength(1);
    expect(await builtInAlerts(pool)).toHaveLength(1);
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(sent.emails).toHaveLength(1);
    expect(await builtInAlerts(pool)).toHaveLength(1);
  });
});
