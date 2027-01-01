import { Kysely, Migrator, PostgresDialect } from "kysely";
import { afterAll, beforeAll, expect, inject, test, vi } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { getAlerts, issueToken } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { type WireEvent, wireEvents } from "./helpers/platform.js";
import { type RenewHarness, agentRow, startRenewHarness, withPool } from "./helpers/renew.js";
import { heartbeat } from "./helpers/response.js";
import { startRuntimePostgres } from "./helpers/runtime-postgres.js";
import { POWERSHELL, WINWORD } from "./helpers/soar.js";
import { type AgentIdentity, enroll } from "./helpers/test-client.js";
import {
  createPgDatabase,
  dropPgDatabase,
  ingestMigrationProvider,
  pgDatabaseUrl,
} from "./helpers/throwaway.js";

// SPEC-042 platform_ac_005 (an agent that says another platform), its half of ingest, part A. An
// agent enrolled as `windows` whose heartbeats say `linux` keeps sending processes, and the rules
// read them; the log says it when what the agent says changes, and not at every heartbeat; ingest's
// runtime role cannot change what the agent enrolled as; and an agent that was there before
// migration 0019_agent_platform reads `windows`.

const DIFFERS = "agent platform differs from its enrollment";
const PRE_0019_DB = "cyberguard_platform_ac_005";

let config: Config;
let harness: RenewHarness;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
});

afterAll(async () => {
  await harness?.close();
});

const enrolledAs = async (platform: string): Promise<AgentIdentity> =>
  enroll(harness.enrollUrl, await issueToken(config), { platform });

/** One heartbeat that says `platform`, taken. */
async function says(
  identity: AgentIdentity,
  platform: string,
  events: WireEvent[] = [],
): Promise<void> {
  const answer = await heartbeat(harness, identity, {
    events,
    agent: { agent_platform: platform },
  });
  expect(answer, platform).toEqual({ status: 200, body: { status: "ok" } });
}

/** What the log said of the agent's platform: each line's level and its two words. */
const differences = (identity: AgentIdentity) =>
  harness.logs
    .filter((line) => line.msg === DIFFERS && line.agent_id === identity.agentId)
    .map((line) => [line.level, line.enrolled_platform, line.said_platform]);

test("platform_ac_005: an agent enrolled as windows that says linux keeps sending processes, and the rules read them", async () => {
  const identity = await enrolledAs("windows");
  const org = `platform-ac-005-${globalThis.crypto.randomUUID().slice(0, 8)}`;
  await withPool(config, (pool) =>
    pool.query("UPDATE agents SET org_id = $1 WHERE agent_id = $2", [org, identity.agentId]),
  );
  // Word starting PowerShell, a second apart, as the agent of Windows sends them.
  const [launch] = wireEvents();
  const start = (pid: number, parentPid: number, image: string, second: bigint): WireEvent => {
    const time = String(BigInt(Date.now() - 60_000) * 1_000_000n + second * 1_000_000_000n);
    return {
      ...(launch as WireEvent),
      event_id: globalThis.crypto.randomUUID(),
      time,
      process: {
        ...(launch?.process as object),
        pid,
        uid: `${identity.agentId}:${pid}`,
        parent_pid: parentPid,
        created_time: time,
        image_file_name: image,
      },
    };
  };
  await says(identity, "linux", [start(4100, 4, WINWORD, 0n), start(4200, 4100, POWERSHELL, 1n)]);

  // The rows carry ClickHouse's present, which can step back: read again until they are past.
  await vi.waitFor(
    async () => {
      await runDetectionCycle(detectConfig(config, org));
      expect(
        (await getAlerts(config, { agentId: identity.agentId })).map((a) => a.rule_id),
      ).toEqual(["rule.office_spawns_script_host"]);
    },
    { timeout: 30_000, interval: 500 },
  );
  expect(await agentRow(config, identity.agentId)).toMatchObject({
    enrolled_platform: "windows",
    platform: "linux",
  });
});

test("platform_ac_005: the log says it once for ten heartbeats, and again when what the agent says changes", async () => {
  const identity = await enrolledAs("windows");
  await says(identity, "windows");
  expect(differences(identity)).toEqual([]);

  for (let i = 0; i < 10; i++) await says(identity, "linux");
  const once = [40, "windows", "linux"];
  expect(differences(identity)).toEqual([once]);

  // Back to its own, which is no difference, and forth again.
  await says(identity, "windows");
  expect(differences(identity)).toEqual([once]);
  await says(identity, "linux");
  await says(identity, "linux");
  expect(differences(identity)).toEqual([once, once]);

  // A text this version does not know is `other`, whatever the text: no line holds it.
  await says(identity, "macos");
  await says(identity, "freebsd");
  expect(differences(identity)).toEqual([once, once, [40, "windows", "other"]]);

  // The other way round, for an agent of a platform whose events are not taken.
  const ofLinux = await enrolledAs("linux");
  await says(ofLinux, "linux");
  await says(ofLinux, "windows");
  await says(ofLinux, "windows");
  expect(differences(ofLinux)).toEqual([[40, "linux", "windows"]]);
  expect((await agentRow(config, ofLinux.agentId))?.enrolled_platform).toBe("linux");
});

test("platform_ac_005: ingest's runtime role inserts what an agent enrolled as, and is refused its UPDATE", async () => {
  const roles = await startRuntimePostgres(config);
  try {
    const agentId = globalThis.crypto.randomUUID();
    const refusal = (text: string) =>
      roles.runtimePool.query(text, [agentId]).then(
        () => null,
        (e: unknown) => (e as { code?: string }).code,
      );
    expect(
      await refusal(
        `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, enrolled_at, expires_at, platform,
                             enrolled_platform)
         VALUES ($1, 'default', '\\x00', 'c', now(), now() + interval '1 day', 'linux', 'linux')`,
      ),
    ).toBeNull();
    // What it says it may write; what it enrolled as it may not.
    expect(await refusal("UPDATE agents SET platform = 'windows' WHERE agent_id = $1")).toBeNull();
    expect(
      await refusal("UPDATE agents SET enrolled_platform = 'windows' WHERE agent_id = $1"),
    ).toBe("42501");
    const { rows } = await roles.superPool.query(
      "SELECT platform, enrolled_platform FROM agents WHERE agent_id = $1",
      [agentId],
    );
    expect(rows).toEqual([{ platform: "windows", enrolled_platform: "linux" }]);
  } finally {
    await roles.stop();
  }
}, 240_000);

test("platform_ac_005: an agent of before the migration reads windows, and the column holds the three words alone", async () => {
  await createPgDatabase(config.INGEST_PG_URL, PRE_0019_DB);
  try {
    const before = { ...config, INGEST_PG_URL: pgDatabaseUrl(config.INGEST_PG_URL, PRE_0019_DB) };
    await withPool(before, async (pool) => {
      const db = new Kysely<unknown>({ dialect: new PostgresDialect({ pool }) });
      const migrator = new Migrator({
        db,
        provider: ingestMigrationProvider(),
        migrationTableName: "platform_ac_005_kysely_migration",
        migrationLockTableName: "platform_ac_005_kysely_migration_lock",
        migrationTableSchema: "ingest",
      });
      const pre = await migrator.migrateTo("0018_ai_notice_sends");
      if (pre.error !== undefined) throw pre.error;
      const agentId = globalThis.crypto.randomUUID();
      await pool.query(
        `INSERT INTO agents (agent_id, pubkey, cert_pem, expires_at, platform)
         VALUES ($1, '\\x00', 'c', now() + interval '1 day', 'linux')`,
        [agentId],
      );
      const post = await migrator.migrateToLatest();
      if (post.error !== undefined) throw post.error;

      const row = await pool.query("SELECT * FROM agents WHERE agent_id = $1", [agentId]);
      expect(row.rows[0]).toMatchObject({ platform: "linux", enrolled_platform: "windows" });
      const refused = await pool
        .query("UPDATE agents SET enrolled_platform = 'macos' WHERE agent_id = $1", [agentId])
        .then(
          () => null,
          (e: unknown) => (e as { code?: string }).code,
        );
      expect(refused).toBe("23514");
    });
  } finally {
    await dropPgDatabase(config.INGEST_PG_URL, PRE_0019_DB);
  }
});
