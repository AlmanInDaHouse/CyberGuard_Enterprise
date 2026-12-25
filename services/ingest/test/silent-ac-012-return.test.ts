import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import type { HostState } from "../src/schemas.js";
import { silenceColumns, silenceValues } from "../src/silence/reading.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { enrolled, heartbeat, statementsDuring } from "./helpers/response.js";
import {
  type SilenceDatabase,
  about,
  bothChannels,
  builtInAlerts,
  emptied,
  hostState,
  incidentsOf,
  insertAgent,
  scanHarness,
  silenceColumnsOf,
  silenceDatabase,
  silencesOf,
  silentFor,
} from "./helpers/silence.js";
import type { AgentIdentity } from "./helpers/test-client.js";

// silent_ac_012 — SPEC-036 Amendment 2026-12-25 §3: how a silence ended. A request accepted 5
// minutes or more after the previous one compares the silence, by the database's clock, with how
// long Windows and the agent's process have been running, and the reading is written with
// `last_seen`, in the same statement. The scan takes it, and one that reads `agent_started` raises
// `cg.agent_stopped` when the silence has no alert (§2, line 7).

const HOUR = 3600;

let db: SilenceDatabase;
let config: Config;
let harness: RenewHarness;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "012");
  ({ config, pool } = db);
  harness = await startRenewHarness(config);
});
afterAll(async () => {
  await harness?.close();
  await db?.drop();
});

/** One accepted request of the agent, with this `host_state`; without one when it is null. */
async function report(identity: AgentIdentity, state: HostState | null): Promise<void> {
  const answer = await heartbeat(harness, identity, {
    ...(state === null ? {} : { body: { host_state: state } }),
  });
  expect(answer).toEqual({ status: 200, body: { status: "ok" } });
}

/** An agent heard now, with this `host_state`. */
async function heard(state: HostState | null = hostState()): Promise<AgentIdentity> {
  const identity = await enrolled(harness, config);
  await report(identity, state);
  return identity;
}

const NO_SILENCE = {
  last_silence_leaving: null,
  last_silence_ended: null,
  last_silence_taken: null,
  since_ago: null,
  until_ago: null,
};

describe("silent_ac_012 — what a request writes", () => {
  test("the kind is kept, and the goodbye is the last request's", async () => {
    const identity = await heard(null);
    const read = () => silenceColumnsOf(pool, identity.agentId);
    expect(await read()).toEqual({ host_kind: null, leaving: null, ...NO_SILENCE });
    for (const leaving of ["stop", "shutdown", "suspend"] as const) {
      await report(identity, hostState({ kind: "server", leaving }));
      expect(await read()).toEqual({ host_kind: "server", leaving, ...NO_SILENCE });
    }
    await report(identity, hostState({ kind: "server" }));
    expect(await read()).toEqual({ host_kind: "server", leaving: null, ...NO_SILENCE });
    // An agent that no longer sends the member says nothing, and is the computer it was.
    await report(identity, hostState({ kind: "server", leaving: "stop" }));
    await report(identity, null);
    expect(await read()).toEqual({ host_kind: "server", leaving: null, ...NO_SILENCE });
    await report(identity, hostState({ kind: "workstation" }));
    expect((await read()).host_kind).toBe("workstation");
  });

  test("one statement writes it all, and the route makes no other write", async () => {
    const identity = await heard(hostState({ leaving: "suspend" }));
    await silentFor(pool, identity.agentId, HOUR);
    const texts = await statementsDuring(harness, async () => {
      await report(identity, hostState({ windows_seconds: 60, agent_seconds: 50 }));
    });
    const writes = texts.filter((t) => !t.trimStart().startsWith("SELECT"));
    expect(writes).toHaveLength(1);
    expect(writes[0]).toContain("last_seen = now()");
    expect(await silenceColumnsOf(pool, identity.agentId)).toEqual({
      host_kind: "workstation",
      leaving: null,
      last_silence_leaving: "suspend",
      last_silence_ended: "windows_started",
      last_silence_taken: false,
      since_ago: about(HOUR),
      until_ago: about(0),
    });
  });

  test.each<[string, number, HostState | null, string | null]>([
    ["4 minutes: too short to be read", 240, hostState({ agent_seconds: 5 }), null],
    ["6 minutes, Windows started", 360, hostState({ windows_seconds: 300 }), "windows_started"],
    [
      "6 minutes, the agent started",
      360,
      hostState({ windows_seconds: 400, agent_seconds: 200 }),
      "agent_started",
    ],
    [
      "6 minutes, the agent started within the minute",
      360,
      hostState({ windows_seconds: 400, agent_seconds: 330 }),
      "reached_again",
    ],
    ["6 minutes, neither", 360, hostState(), "reached_again"],
    ["6 minutes, an agent that says nothing", 360, null, "unknown"],
    [
      "10 hours, Windows started",
      10 * HOUR,
      hostState({ windows_seconds: 9 * HOUR, agent_seconds: 9 * HOUR }),
      "windows_started",
    ],
    [
      "10 hours, the agent started",
      10 * HOUR,
      hostState({ windows_seconds: 11 * HOUR, agent_seconds: 9 * HOUR }),
      "agent_started",
    ],
    ["10 hours, asleep all along", 10 * HOUR, hostState(), "reached_again"],
  ])("after %s", async (_name, seconds, state, ended) => {
    const identity = await heard();
    await silentFor(pool, identity.agentId, seconds);
    await report(identity, state);
    const row = await silenceColumnsOf(pool, identity.agentId);
    expect(row.last_silence_ended).toBe(ended);
    expect(row.last_silence_taken).toBe(ended === null ? null : false);
    if (ended !== null) expect(row.since_ago).toEqual(about(seconds));
  });

  test("an agent killed and started again while the server could not be reached reads agent_started", async () => {
    // Killed 10 seconds after its last request, back a minute later, heard an hour after it.
    const identity = await heard();
    await silentFor(pool, identity.agentId, HOUR);
    await report(identity, hostState({ agent_seconds: HOUR - 70 }));
    expect((await silenceColumnsOf(pool, identity.agentId)).last_silence_ended).toBe(
      "agent_started",
    );
  });

  test("the endpoint's clock, an hour wrong inside the envelope, changes none", async () => {
    for (const hours of [-1, 1]) {
      const identity = await heard();
      await silentFor(pool, identity.agentId, 2 * HOUR);
      const answer = await heartbeat(harness, identity, {
        body: {
          host_state: hostState(),
          sent_at: new Date(Date.now() + hours * HOUR * 1000).toISOString(),
        },
      });
      expect(answer.status).toBe(200);
      expect(await silenceColumnsOf(pool, identity.agentId)).toMatchObject({
        last_silence_ended: "reached_again",
        since_ago: about(2 * HOUR),
      });
    }
  });

  test("a second reading before the scan took the first: an agent_started is the one kept", async () => {
    const STARTED = hostState({ agent_seconds: 0 });
    const SAME = hostState();
    const REBOOTED = hostState({ windows_seconds: 0, agent_seconds: 0 });
    for (const [first, second, kept, since] of [
      [STARTED, SAME, "agent_started", 1200],
      [STARTED, REBOOTED, "agent_started", 1200],
      [STARTED, null, "agent_started", 1200],
      [SAME, STARTED, "agent_started", 600],
      [REBOOTED, SAME, "reached_again", 600],
      // Two of them: the later one, which nothing has judged.
      [STARTED, STARTED, "agent_started", 600],
    ] as const) {
      const identity = await heard();
      await silentFor(pool, identity.agentId, 1200);
      await report(identity, first);
      // The first silence began 1200 seconds ago and the second 600: the database's time went by
      // between the two requests as the test's did not.
      await silentFor(pool, identity.agentId, 600);
      await report(identity, second);
      const name = `${JSON.stringify(first)} then ${JSON.stringify(second)}`;
      expect(await silenceColumnsOf(pool, identity.agentId), name).toMatchObject({
        last_silence_ended: kept,
        last_silence_taken: false,
        since_ago: about(since),
      });
      // Once taken, the next reading is written whatever it says.
      await pool.query("UPDATE agents SET last_silence_taken = true WHERE agent_id = $1", [
        identity.agentId,
      ]);
      await silentFor(pool, identity.agentId, 400);
      await report(identity, SAME);
      expect(await silenceColumnsOf(pool, identity.agentId), name).toMatchObject({
        last_silence_ended: "reached_again",
        last_silence_taken: false,
        since_ago: about(400),
      });
    }
  });
});

// Each side of §3's limits, to the second: the fragment of the route's statement that writes the
// reading, run on a silence of an exact length, `now()` being one transaction's.
describe("silent_ac_012 — the limits of each reading", () => {
  const LENGTH = 600;

  async function readingOf(length: number, state: HostState | null): Promise<string | null> {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const agentId = globalThis.crypto.randomUUID();
      await client.query(
        `INSERT INTO agents (agent_id, pubkey, cert_pem, expires_at, last_seen)
         VALUES ($1, '\\x00', 'c', now(), now() - make_interval(secs => $2))`,
        [agentId, length],
      );
      const r = await client.query<{ ended: string | null }>(
        `UPDATE agents SET last_seen = now(), ${silenceColumns(2)} WHERE agent_id = $1
         RETURNING last_silence_ended AS ended`,
        [agentId, ...silenceValues(state)],
      );
      return r.rows[0]?.ended ?? null;
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  }

  test.each<[string, number, Partial<HostState>, string | null]>([
    ["299 seconds", 299, {}, null],
    ["299.999999 seconds", 299.999999, {}, null],
    ["300 seconds", 300, {}, "reached_again"],
    ["Windows' count one second short", LENGTH, { windows_seconds: 599 }, "windows_started"],
    [
      "Windows' count as long as the silence",
      LENGTH,
      { windows_seconds: 600, agent_seconds: 600 },
      "reached_again",
    ],
    ["the agent's count 60 seconds short", LENGTH, { agent_seconds: 540 }, "reached_again"],
    ["the agent's count 61 seconds short", LENGTH, { agent_seconds: 539 }, "agent_started"],
    [
      "Windows' and the agent's both short",
      LENGTH,
      { windows_seconds: 599, agent_seconds: 0 },
      "windows_started",
    ],
    [
      "the largest counts of the member's form",
      LENGTH,
      { windows_seconds: Number.MAX_SAFE_INTEGER, agent_seconds: Number.MAX_SAFE_INTEGER },
      "reached_again",
    ],
  ])("%s", async (_name, length, members, ended) => {
    expect(await readingOf(length, hostState(members))).toBe(ended);
  });

  test("no host_state, and no request before this one", async () => {
    expect(await readingOf(LENGTH, null)).toBe("unknown");
    const identity = await enrolled(harness, config);
    await report(identity, hostState({ windows_seconds: 0, agent_seconds: 0 }));
    expect(await silenceColumnsOf(pool, identity.agentId)).toMatchObject(NO_SILENCE);
  });
});

describe("silent_ac_012 — line 7: an agent that comes back started again", () => {
  const STARTED = hostState({ agent_seconds: 5 });

  beforeEach(() => emptied(pool));

  test.each(["stop", "shutdown", "suspend", undefined] as const)(
    "whatever it had said (%s), it raises once, as soon as ingest starts",
    async (leaving) => {
      const identity = await heard(hostState(leaving === undefined ? {} : { leaving }));
      await silentFor(pool, identity.agentId, 6 * 60);
      const start = await pool.query<{ us: string; ms: string }>(
        `SELECT (extract(epoch FROM last_seen) * 1000000)::bigint::text AS us,
                floor(extract(epoch FROM last_seen) * 1000)::bigint::text AS ms FROM agents`,
      );
      await report(identity, STARTED);
      const sent = bothChannels();
      // The guard at its very start: line 7 needs none.
      const h = scanHarness(pool, { notify: sent.notify, healthyMs: 0 });
      await h.scan();
      await h.scan();
      const alerts = await pool.query(
        `SELECT agent_id, rule_id, title, severity_id, dedup_key,
                (extract(epoch FROM event_time) * 1000000)::bigint::text AS us FROM alerts`,
      );
      const ms = BigInt(start.rows[0]?.ms as string);
      expect(alerts.rows).toEqual([
        {
          agent_id: identity.agentId,
          rule_id: "cg.agent_stopped",
          title: "Agent stopped while the computer was on",
          severity_id: 4,
          dedup_key: `${identity.agentId}::cg.agent_stopped::silence/${ms}::${ms / 300_000n}`,
          us: start.rows[0]?.us,
        },
      ]);
      expect((await incidentsOf(pool)).map((i) => i.severity_id)).toEqual([4]);
      expect(await silencesOf(pool)).toEqual([
        expect.objectContaining({
          agent_id: identity.agentId,
          leaving: leaving ?? null,
          open: false,
          ended: "agent_started",
          alert_id: expect.any(String),
        }),
      ]);
      expect(sent.emails).toHaveLength(1);
      expect(sent.posts).toEqual([
        expect.objectContaining({ rule_ids: ["cg.agent_stopped"], severity_id: 4 }),
      ]);
      expect((await silenceColumnsOf(pool, identity.agentId)).last_silence_taken).toBe(true);
      expect(h.logged("agent_silence_resumed")).toHaveLength(1);
    },
  );

  test("the other readings raise nothing, and leave no row of a silence that had none", async () => {
    for (const state of [
      hostState({ windows_seconds: 0, agent_seconds: 0 }),
      hostState(),
      null,
    ] as const) {
      const identity = await heard();
      await silentFor(pool, identity.agentId, 6 * 60);
      await report(identity, state);
      const h = scanHarness(pool);
      await h.scan();
      expect([await builtInAlerts(pool), await silencesOf(pool), h.lines]).toEqual([[], [], []]);
      expect((await silenceColumnsOf(pool, identity.agentId)).last_silence_taken).toBe(true);
    }
  });

  test("a silence that has its alert raises no other, and shows how it ended", async () => {
    const identity = await heard(hostState({ kind: "server" }));
    await silentFor(pool, identity.agentId, 16 * 60);
    const h = scanHarness(pool);
    await h.scan();
    await report(identity, { ...STARTED, kind: "server" });
    await h.scan();
    expect((await builtInAlerts(pool)).map((a) => a.rule_id)).toEqual(["cg.agent_silent"]);
    expect(await silencesOf(pool)).toEqual([
      expect.objectContaining({ open: false, ended: "agent_started" }),
    ]);
    // It stays open, for a person.
    expect((await incidentsOf(pool)).map((i) => i.status)).toEqual(["open"]);
  });

  test("a silence recorded without an alert gains one on its row", async () => {
    const identity = await heard();
    await silentFor(pool, identity.agentId, HOUR);
    const h = scanHarness(pool);
    await h.scan();
    expect(await silencesOf(pool)).toEqual([
      expect.objectContaining({ alert_id: null, open: true }),
    ]);
    await report(identity, STARTED);
    await h.scan();
    expect(await silencesOf(pool)).toEqual([
      expect.objectContaining({
        alert_id: expect.any(String),
        incident_id: expect.any(String),
        open: false,
        ended: "agent_started",
      }),
    ]);
    expect((await builtInAlerts(pool)).map((a) => a.rule_id)).toEqual(["cg.agent_stopped"]);
  });

  test("a revoked agent's raises nothing", async () => {
    const identity = await heard();
    await silentFor(pool, identity.agentId, 6 * 60);
    await report(identity, STARTED);
    await pool.query("UPDATE agents SET revoked_at = now(), revocation_reason = 'r'");
    await scanHarness(pool).scan();
    expect(await builtInAlerts(pool)).toEqual([]);
    expect((await silenceColumnsOf(pool, identity.agentId)).last_silence_taken).toBe(true);
  });

  test("101 of them: 100 in a scan, and the last in the next", async () => {
    await insertAgent(pool, { ago: 10 });
    await pool.query(
      `INSERT INTO agents (agent_id, pubkey, cert_pem, expires_at, last_seen, last_silence_since,
         last_silence_until, last_silence_ended, last_silence_taken)
       SELECT gen_random_uuid(), '\\x00', 'c', now(), now(), now() - make_interval(mins => 10 + n),
              now(), 'agent_started', false FROM generate_series(1, 101) AS n`,
    );
    const h = scanHarness(pool);
    await h.scan();
    expect(await builtInAlerts(pool)).toHaveLength(100);
    await h.scan();
    expect(await builtInAlerts(pool)).toHaveLength(101);
  });
});
