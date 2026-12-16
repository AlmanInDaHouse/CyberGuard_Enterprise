import { cpSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { recordRuleCatalog } from "../src/detect/catalog.js";
import { loadRules } from "../src/detect/engine.js";
import type { SigmaCategory, SigmaRule } from "../src/detect/types.js";
import { startIngest } from "../src/server.js";
import { RULES_WINDOWS_DIR } from "./helpers/detect.js";
import { createPgDatabase, dropPgDatabase, pgDatabaseUrl } from "./helpers/throwaway.js";

// suppress_ac_006 — SPEC-031 §Operational §3: after its migrations and before its listeners
// open, ingest writes the rule catalog from the rules it loaded: each loaded rule upserted with
// its fields, `loaded = true` and `last_loaded_at = now()`; every other row `loaded = false`, its
// times unchanged; with the off-switch no rule is loaded. A failure of the write stops the
// start. The starts run against a database of their own (debt #8), so that the suite's shared
// catalog is not this file's to change.

const DB = "cyberguard_suppress_ac_006";

interface CatalogRow {
  rule_id: string;
  title: string;
  level: string;
  severity_id: number;
  category: string;
  class_uid: number;
  cg_mitre: { tactics: string[]; techniques: string[] };
  loaded: boolean;
  first_loaded_at: Date;
  last_loaded_at: Date;
}

let base: Config;
let url: string;
let pool: pg.Pool;
const dirs: string[] = [];

beforeAll(async () => {
  base = inject("ingestConfig");
  await createPgDatabase(base.INGEST_PG_URL, DB);
  url = pgDatabaseUrl(base.INGEST_PG_URL, DB);
  pool = new pg.Pool({ connectionString: url });
  pool.on("error", () => {});
});
afterAll(async () => {
  await pool?.end();
  await dropPgDatabase(base.INGEST_PG_URL, DB);
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

/** The config of a start against this file's database: its migrations run, its own server
 *  certificate's files, the rules of `rulesDir`, the driver on unless `intervalMs` is 0. */
function startConfig(rulesDir: string, intervalMs = 10_000): Config {
  const certs = tempDir("cg-suppress-ac-006-certs-");
  return {
    ...base,
    INGEST_PG_URL: url,
    INGEST_RUN_MIGRATIONS: true,
    INGEST_SERVER_CERT_PATH: join(certs, "server.pem"),
    INGEST_SERVER_KEY_PATH: join(certs, "server-key.pem"),
    INGEST_DETECT_RULES_DIR: rulesDir,
    INGEST_DETECT_INTERVAL_MS: intervalMs,
  };
}

async function startAndClose(config: Config): Promise<void> {
  const server = await startIngest(config);
  await server.close();
}

async function catalog(): Promise<CatalogRow[]> {
  const r = await pool.query<CatalogRow>(
    `SELECT rule_id, title, level, severity_id, category, class_uid, cg_mitre, loaded,
            first_loaded_at, last_loaded_at
       FROM ingest.detection_rules ORDER BY rule_id`,
  );
  return r.rows;
}

test("suppress_ac_006: a start records its rules; a later start without one unloads it and keeps its times; the off-switch loads none", async () => {
  const rulesDir = tempDir("cg-suppress-ac-006-rules-");
  cpSync(RULES_WINDOWS_DIR, rulesDir, { recursive: true });
  const rules = loadRules(rulesDir);
  expect(rules.length).toBeGreaterThan(1);

  await startAndClose(startConfig(rulesDir));
  const first = await catalog();
  expect(first.map((r) => r.rule_id)).toEqual(rules.map((r) => r.id).sort());
  // The shipped set holds SPEC-030's three categories, each catalogued with its class.
  const classOf: Record<string, number> = {
    process_creation: 1007,
    network_connection: 4001,
    authentication: 3002,
  };
  expect([...new Set(first.map((r) => r.class_uid))].sort()).toEqual([1007, 3002, 4001]);
  for (const rule of rules) {
    const row = first.find((r) => r.rule_id === rule.id);
    expect(row).toMatchObject({
      title: rule.title,
      level: rule.level,
      severity_id: rule.severityId,
      category: rule.logsourceCategory,
      class_uid: classOf[rule.logsourceCategory],
      cg_mitre: rule.cgMitre,
      loaded: true,
    });
  }

  // A second start without one of the rules.
  const dropped = rules[0]?.id ?? "";
  const file = readdirSync(rulesDir).find((f) => `rule.${f.replace(/\.ya?ml$/, "")}` === dropped);
  rmSync(join(rulesDir, file ?? "missing"));
  await new Promise((resolve) => setTimeout(resolve, 20));
  await startAndClose(startConfig(rulesDir));
  const second = await catalog();
  expect(second).toHaveLength(first.length);
  for (const row of second) {
    const before = first.find((r) => r.rule_id === row.rule_id);
    expect(row.first_loaded_at).toEqual(before?.first_loaded_at);
    if (row.rule_id === dropped) {
      expect(row.loaded).toBe(false);
      expect(row.last_loaded_at).toEqual(before?.last_loaded_at);
    } else {
      expect(row.loaded).toBe(true);
      expect(row.last_loaded_at.getTime()).toBeGreaterThan(before?.last_loaded_at.getTime() ?? 0);
    }
  }

  // A start with the off-switch loads no rule: no row is left loaded, none removed.
  await startAndClose(startConfig(rulesDir, 0));
  const off = await catalog();
  expect(off).toHaveLength(first.length);
  expect(off.filter((r) => r.loaded)).toEqual([]);
});

test("suppress_ac_006: each rule's class is its category's, and a category without one refuses the write whole", async () => {
  // The schema, and a start that loads no rule.
  await startAndClose(startConfig(RULES_WINDOWS_DIR, 0));
  const [model] = loadRules(RULES_WINDOWS_DIR);
  if (model === undefined) throw new Error("the bundle holds no rule");
  // SPEC-030 types a rule's category as the three it evaluates; the last case below hands the
  // catalog a fourth on purpose, as a loader that admitted it would.
  const ruleOf = (id: string, logsourceCategory: string): SigmaRule => ({
    ...model,
    id,
    title: id,
    logsourceCategory: logsourceCategory as SigmaCategory,
  });
  await recordRuleCatalog(pool, [
    ruleOf("rule.suppress_ac_006_process", "process_creation"),
    ruleOf("rule.suppress_ac_006_network", "network_connection"),
    ruleOf("rule.suppress_ac_006_logon", "authentication"),
  ]);
  const loaded = (await catalog()).filter((r) => r.loaded);
  expect(loaded.map((r) => [r.rule_id, r.category, r.class_uid])).toEqual([
    ["rule.suppress_ac_006_logon", "authentication", 3002],
    ["rule.suppress_ac_006_network", "network_connection", 4001],
    ["rule.suppress_ac_006_process", "process_creation", 1007],
  ]);

  // A category no SPEC gives a CGES class: the write is refused, the rule before it included,
  // and the catalog is left as it was.
  const before = await catalog();
  await expect(
    recordRuleCatalog(pool, [
      ruleOf("rule.suppress_ac_006_second", "process_creation"),
      ruleOf("rule.suppress_ac_006_file", "file_event"),
    ]),
  ).rejects.toThrow('rule rule.suppress_ac_006_file: logsource.category "file_event"');
  expect(await catalog()).toEqual(before);
});

test("suppress_ac_006: a failure of the catalog's write stops the start", async () => {
  await pool.query(`
    CREATE OR REPLACE FUNCTION public.suppress_ac_006_refuse() RETURNS trigger
      LANGUAGE plpgsql AS $$
    BEGIN
      RAISE EXCEPTION 'the catalog write is refused (test)';
    END
    $$`);
  await pool.query(`
    CREATE TRIGGER suppress_ac_006_refuse BEFORE INSERT OR UPDATE ON ingest.detection_rules
      FOR EACH ROW EXECUTE FUNCTION public.suppress_ac_006_refuse()`);
  try {
    await expect(startIngest(startConfig(RULES_WINDOWS_DIR))).rejects.toThrow(
      "the catalog write is refused (test)",
    );
  } finally {
    await pool.query("DROP TRIGGER suppress_ac_006_refuse ON ingest.detection_rules");
  }
});
