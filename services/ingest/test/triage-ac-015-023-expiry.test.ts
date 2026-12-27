import { afterAll, afterEach, beforeAll, expect, inject, test, vi } from "vitest";
import { type IngestServer, startIngest } from "../src/server.js";
import {
  keptAct,
  keptCopy,
  keptMark,
  keptRows,
  keptText,
  migrateAi,
  relayAt,
  runtimeConfig,
} from "./helpers/ai.js";
import { type RuntimePostgres, startRuntimePostgres } from "./helpers/runtime-postgres.js";
import { insertAgent } from "./helpers/silence.js";
import { type FakeSmtp, fakeSmtp } from "./helpers/smtp.js";
import { seedOfficeSpawn } from "./helpers/soar.js";

// triage_ac_015 and triage_ac_023, ingest's parts: ingest as it runs, as `cg_ingest`, on the bundle's
// Postgres, with no process of the AI. When it calls is triage-ac-015-023-minute.test.ts's; here a
// round follows the last after 250 ms.

const DAY = 24;
const ORG = `ai-expiry-${Date.now()}`;

let stack: RuntimePostgres;
let relay: FakeSmtp;
let server: IngestServer | undefined;

beforeAll(async () => {
  stack = await startRuntimePostgres(inject("ingestConfig"));
  relay = await fakeSmtp({ offerAuth: false });
}, 240_000);
afterEach(async () => {
  await server?.close();
  server = undefined;
});
afterAll(async () => {
  await relay?.close();
  await stack?.stop();
});

interface Line {
  msg: string;
  level: number;
  code?: string;
}

/** Ingest started, and its lines about the deletion, in order. */
async function started(intervalMs = 250): Promise<{ lines: () => Line[] }> {
  const lines: Line[] = [];
  server = await startIngest(
    runtimeConfig(stack, { ...relayAt(relay.port), INGEST_DETECT_INTERVAL_MS: 500 }),
    {
      aiIntervalMs: intervalMs,
      appLogStream: { write: (line) => lines.push(JSON.parse(line) as Line) },
    },
  );
  return { lines: () => lines.filter((l) => l.msg.startsWith("ai_expiry")) };
}

const soon = { timeout: 20_000, interval: 100 };

test("triage_ac_023 (the function missing): one line, and an event that a rule matches gives its alert and its email", async () => {
  const agentId = await insertAgent(stack.superPool, { ago: 1, orgId: ORG });
  await seedOfficeSpawn(stack.runtime, ORG, agentId);
  const { lines } = await started();

  await vi.waitFor(async () => {
    const alerts = await stack.superPool.query("SELECT rule_id FROM alerts WHERE org_id = $1", [
      ORG,
    ]);
    expect(alerts.rows.length).toBeGreaterThan(0);
    expect(relay.commands).toContain("RCPT TO:<soc-team@cyberguard.test>");
    expect(relay.commands).toContain("DATA");
  }, soon);
  // Several rounds have failed by now.
  await new Promise((resolve) => setTimeout(resolve, 1500));
  expect(lines()).toEqual([
    expect.objectContaining({ level: 50, msg: "ai_expiry_failed", code: "42501" }),
  ]);

  // `ai-migrate` works at last, with ingest running.
  await migrateAi(stack);
  await vi.waitFor(() => expect(lines()).toHaveLength(2), soon);
  expect(lines()[1]).toMatchObject({ level: 30, msg: "ai_expiry_works_again" });
});

test("triage_ac_015 (what is kept): of each kind, what is past its end goes and what is before it stays", async () => {
  const pool = stack.superPool;
  await migrateAi(stack);
  const kept = [
    await keptText(pool, { rating: "high", ageHours: 364 * DAY }),
    await keptText(pool, { rating: "low", ageHours: 29 * DAY }),
  ];
  await keptText(pool, { rating: "high", ageHours: 365 * DAY + 1 });
  await keptText(pool, { rating: "low", ageHours: 30 * DAY + 1 });
  for (const ageHours of [29 * DAY, 30 * DAY + 1]) await keptMark(pool, ageHours);
  for (const ageHours of [364 * DAY, 365 * DAY + 1]) await keptAct(pool, ageHours);
  // One copy past its hour, one with an hour to go, and one that ends while ingest runs.
  for (const ageSeconds of [3601, 0, 3594]) await keptCopy(pool, ageSeconds);
  expect(await keptRows(pool)).toEqual({ texts: 4, maps: 4, marks: 6, acts: 2, copies: 3 });

  const { lines } = await started();
  const left = { texts: 2, maps: 2, marks: 3, acts: 1 };
  await vi.waitFor(async () => expect(await keptRows(pool)).toMatchObject(left), soon);
  await vi.waitFor(async () => expect(await keptRows(pool)).toEqual({ ...left, copies: 1 }), soon);
  // Called again and again, it deletes nothing before its end.
  await new Promise((resolve) => setTimeout(resolve, 1500));
  expect(await keptRows(pool)).toEqual({ ...left, copies: 1 });
  const texts = await pool.query<{ text_id: string }>("SELECT text_id FROM ai.texts ORDER BY 1");
  expect(texts.rows.map((r) => r.text_id)).toEqual(kept);
  expect(lines()).toEqual([]);
});

test("triage_ac_023 (the key removed): 29 days after it what was kept stays, and 31 days after it ingest's next call leaves none", async () => {
  const pool = stack.superPool;
  await pool.query(
    `INSERT INTO ai.switches (org_id, function, turned_on, user_id)
     VALUES ('default', 'triage', false, gen_random_uuid())`,
  );
  await pool.query(
    "INSERT INTO ai.usage (org_id, function, day) VALUES ('default', 'triage', '2026-12-01')",
  );
  const removed = (days: number) =>
    pool.query(
      "UPDATE ai.installation SET key_removed_at = now() - make_interval(hours => 24 * $1)",
      [days],
    );
  await removed(29);
  const before = await keptRows(pool);
  await keptText(pool, { rating: "low", ageHours: 30 * DAY + 1 });
  await started();
  await vi.waitFor(async () => expect(await keptRows(pool)).toEqual(before), soon);
  expect(before).toEqual({ texts: 2, maps: 2, marks: 3, acts: 1, copies: 1 });

  // Nothing started again: the date alone passes.
  await removed(31);
  await vi.waitFor(
    async () =>
      expect(await keptRows(pool)).toEqual({ texts: 0, maps: 0, marks: 0, acts: 0, copies: 0 }),
    soon,
  );
  const stays = await pool.query(
    "SELECT (SELECT count(*) FROM ai.switches)::int AS switches, (SELECT count(*) FROM ai.usage)::int AS usage",
  );
  expect(stays.rows).toEqual([{ switches: 1, usage: 1 }]);
});
