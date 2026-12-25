import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Ajv2020 as Ajv2020Class, ValidateFunction } from "ajv/dist/2020.js";
import { Kysely, type Migration, PostgresDialect } from "kysely";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";

// silent_ac_007 — ADR-0012 Amendment 2026-12-18 items 2 to 4 and 7; SPEC-036 §Data contracts §6
// and its Amendment 2026-12-25 §6: a built-in rule's alert, `cg.<name>`, is a `rule` alert with
// no source event, and every other alert keeps at least one. The `alerts` constraint and
// `classes/alert.json` accept and refuse the same alerts.
//
// Every insert runs inside a BEGIN/ROLLBACK, so nothing persists in the Postgres the suite shares.

const MIGRATION = "../src/db/migrations/0016_agent_silences.js";
const CGES = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "schemas",
  "cges",
  "v0.1",
);
const Ajv2020 = (
  createRequire(import.meta.url)("ajv/dist/2020") as { Ajv2020: typeof Ajv2020Class }
).Ajv2020;

interface AlertCase {
  name: string;
  source: "rule" | "ml" | "hybrid";
  ruleId: string | null;
  events: number;
}

const ACCEPTED: AlertCase[] = [
  { name: "cg.agent_silent, rule, no event", source: "rule", ruleId: "cg.agent_silent", events: 0 },
  {
    name: "cg.agent_stopped, rule, no event",
    source: "rule",
    ruleId: "cg.agent_stopped",
    events: 0,
  },
  { name: "rule.x, one event", source: "rule", ruleId: "rule.x", events: 1 },
  { name: "ml, no rule, one event", source: "ml", ruleId: null, events: 1 },
];
const REFUSED: AlertCase[] = [
  {
    name: "cg.agent_silent, rule, one event",
    source: "rule",
    ruleId: "cg.agent_silent",
    events: 1,
  },
  { name: "cg.agent_silent, ml", source: "ml", ruleId: "cg.agent_silent", events: 0 },
  { name: "cg.agent_silent, hybrid", source: "hybrid", ruleId: "cg.agent_silent", events: 0 },
  {
    name: "cg.agent_stopped, rule, one event",
    source: "rule",
    ruleId: "cg.agent_stopped",
    events: 1,
  },
  { name: "cg.agent_stopped, ml", source: "ml", ruleId: "cg.agent_stopped", events: 0 },
  { name: "cg.agent_stopped, hybrid", source: "hybrid", ruleId: "cg.agent_stopped", events: 0 },
  { name: "rule.x, no event", source: "rule", ruleId: "rule.x", events: 0 },
  { name: "ml, no rule, no event", source: "ml", ruleId: null, events: 0 },
];

let client: pg.Client;
let config: Config;
let alertDocument: ValidateFunction;

beforeAll(async () => {
  config = inject("ingestConfig");
  client = new pg.Client({ connectionString: config.INGEST_PG_URL });
  await client.connect();
  const ajv = new Ajv2020({ strict: false });
  alertDocument = ajv.compile(
    JSON.parse(readFileSync(join(CGES, "classes", "alert.json"), "utf8")) as object,
  );
});
afterAll(async () => {
  await client?.end();
});

const eventIds = (n: number): string[] =>
  Array.from({ length: n }, () => globalThis.crypto.randomUUID());

/** The SQLSTATE and the constraint the insert of an alert like `c` fails with, or null. */
async function insertFailure(c: AlertCase): Promise<string | null> {
  await client.query("BEGIN");
  try {
    const agentId = globalThis.crypto.randomUUID();
    await client.query(
      "INSERT INTO agents (agent_id, pubkey, cert_pem, expires_at) VALUES ($1, '\\x00', 'c', now())",
      [agentId],
    );
    return await client
      .query(
        `INSERT INTO alerts
           (alert_id, agent_id, title, severity_id, cg_detection_source, rule_id, model_id,
            source_events, heuristic_score, ml_score, final_score, dedup_key, event_time)
         VALUES (gen_random_uuid(), $1, 't', 3, $2, $3, $4, $5::uuid[], 0.6, 0.6, 0.6, $6, now())`,
        [
          agentId,
          c.source,
          c.ruleId,
          c.source === "rule" ? null : "model.x",
          eventIds(c.events),
          `${agentId}::silent-ac-007`,
        ],
      )
      .then(
        () => null,
        (e: unknown) => {
          const err = e as { code?: string; constraint?: string };
          return `${err.code} ${err.constraint}`;
        },
      );
  } finally {
    await client.query("ROLLBACK");
  }
}

/** The same alert as a CGES document. */
function documentOf(c: AlertCase): Record<string, unknown> {
  return {
    category_uid: 10,
    class_uid: 10001,
    cg_kind: "alert",
    activity_id: 1,
    alert_id: "01934abc-def0-7200-89ab-000000000001",
    title: "t",
    cg_detection_source: c.source,
    source_events: eventIds(c.events),
    ...(c.ruleId === null ? {} : { rule_id: c.ruleId }),
    ...(c.source === "rule" ? {} : { model_id: "model.x" }),
    dedup_key: "k",
  };
}

describe("silent_ac_007 — the alerts constraint and alert.json", () => {
  test.each(ACCEPTED)("accepted: $name", async (c) => {
    expect(await insertFailure(c)).toBeNull();
    expect(alertDocument(documentOf(c)), JSON.stringify(alertDocument.errors)).toBe(true);
  });

  test.each(REFUSED)("refused: $name", async (c) => {
    expect(await insertFailure(c)).toBe("23514 alerts_source_events_nonempty");
    expect(alertDocument(documentOf(c))).toBe(false);
  });

  test("an id that only resembles a built-in's keeps its source event", async () => {
    for (const ruleId of ["cg.", "cg.Agent", "xcg.agent_silent", "cg.agent_silent x", "cgx"]) {
      const none: AlertCase = { name: ruleId, source: "rule", ruleId, events: 0 };
      expect(await insertFailure(none), ruleId).toBe("23514 alerts_source_events_nonempty");
      expect(alertDocument(documentOf(none)), ruleId).toBe(false);
      const one = { ...none, events: 1 };
      expect(await insertFailure(one), ruleId).toBeNull();
      expect(alertDocument(documentOf(one)), ruleId).toBe(true);
    }
  });

  test("event.json takes the built-in's example, and refuses each alert example that breaks the rule", () => {
    const ajv = new Ajv2020({ strict: false, validateFormats: false });
    for (const dir of ["common", "objects", "classes"]) {
      for (const file of readdirSync(join(CGES, dir))) {
        ajv.addSchema(JSON.parse(readFileSync(join(CGES, dir, file), "utf8")) as object);
      }
    }
    const event = ajv.compile(JSON.parse(readFileSync(join(CGES, "event.json"), "utf8")) as object);
    const read = (path: string) => JSON.parse(readFileSync(join(CGES, path), "utf8")) as unknown;
    expect(event(read("examples/07_alert_built_in_rule.json")), JSON.stringify(event.errors)).toBe(
      true,
    );
    expect(event(read("examples/04_alert_rule_source.json"))).toBe(true);
    expect(event(read("examples/05_alert_ml_source.json"))).toBe(true);
    for (const file of [
      "08_alert_rule_without_source_event.json",
      "09_alert_built_in_with_source_event.json",
      "10_alert_built_in_hybrid.json",
    ]) {
      expect(event(read(`examples-invalid/${file}`)), file).toBe(false);
    }
  });

  test("the migration run twice leaves the constraint as it was", async () => {
    const definition = async () =>
      (
        await client.query<{ def: string }>(
          `SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
            WHERE conname = 'alerts_source_events_nonempty'`,
        )
      ).rows;
    const before = await definition();
    expect(before).toHaveLength(1);
    expect(before[0]?.def).toContain("^cg[.][a-z0-9_]+$");
    const migration = (await import(MIGRATION)) as Migration;
    const db = new Kysely<unknown>({
      dialect: new PostgresDialect({
        pool: new pg.Pool({ connectionString: config.INGEST_PG_URL }),
      }),
    });
    try {
      for (let i = 0; i < 2; i++) {
        await db.transaction().execute((trx) => migration.up(trx));
      }
    } finally {
      await db.destroy();
    }
    expect(await definition()).toEqual(before);
  });
});
