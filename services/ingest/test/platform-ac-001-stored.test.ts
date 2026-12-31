import { afterAll, beforeAll, expect, inject, test, vi } from "vitest";
import type { Config } from "../src/config.js";
import { issueToken } from "./helpers/db.js";
import { storedPlatforms, storedRows, wireEvents } from "./helpers/platform.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { heartbeat } from "./helpers/response.js";
import { enroll } from "./helpers/test-client.js";
import {
  bootstrapChDatabase,
  createChDatabase,
  dropChDatabase,
  withChClient,
} from "./helpers/throwaway.js";

// SPEC-042 platform_ac_001 (each event carries its platform), part A. Each event of an agent
// enrolled as `windows` is stored with it, also when its heartbeat says `linux`; a row written
// before the column reads `windows`; a second run of the bootstrap changes nothing. As in
// net_ac_003, the case that needs a table without the column runs in a database of its own.

const THROWAWAY_DB = "platform_ac_001";

let config: Config;
let harness: RenewHarness;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
  await createChDatabase(config, THROWAWAY_DB);
});

afterAll(async () => {
  await harness?.close();
  await dropChDatabase(config, THROWAWAY_DB);
});

test("platform_ac_001: each event of an agent enrolled as windows is stored as windows, also when its heartbeat says linux", async () => {
  const identity = await enroll(harness.enrollUrl, await issueToken(config), {
    platform: "windows",
  });
  const insert = vi.spyOn(harness.services.ch, "insert");
  try {
    const sent: string[] = [];
    for (const says of ["windows", "linux"]) {
      const events = wireEvents();
      const answer = await heartbeat(harness, identity, {
        events,
        agent: { agent_platform: says },
      });
      expect(answer, says).toEqual({ status: 200, body: { status: "ok" } });
      sent.push(...events.map((e) => e.event_id));
    }
    const stored = new Map(
      (await storedRows(config, "cges_events", identity.agentId)).map((r) => [r.event_id, r]),
    );
    expect(sent.map((id) => stored.get(id)?.platform)).toEqual(sent.map(() => "windows"));
    // As the elevated run reads its own (platform_ac_009, in detect-ac-001-marquee.test.ts).
    expect(await storedPlatforms(config, identity.agentId)).toEqual(["windows"]);

    // The route writes it, whatever the column's default is.
    const written = insert.mock.calls.flatMap(([params]) =>
      params.table === "cges_events" ? (params.values as Record<string, unknown>[]) : [],
    );
    expect(written.map((r) => [r.event_id, r.platform])).toEqual(sent.map((id) => [id, "windows"]));
  } finally {
    insert.mockRestore();
  }
});

test("platform_ac_001: a row written before the column reads windows, and a second bootstrap changes nothing", async () => {
  const text = (query: string) =>
    withChClient(config, THROWAWAY_DB, async (ch) =>
      (await (await ch.query({ query, format: "TabSeparatedRaw" })).text()).trim(),
    );
  const column = `
    SELECT type, default_kind, default_expression FROM system.columns
    WHERE database = currentDatabase() AND table = 'cges_events' AND name = 'platform'`;
  const EXPECTED = ["String", "DEFAULT", "'windows'"].join("\t");

  // A new table has it.
  await bootstrapChDatabase(config, THROWAWAY_DB);
  expect(await text(column)).toBe(EXPECTED);

  // A table as the release before left it, with an event in it.
  await withChClient(config, THROWAWAY_DB, async (ch) => {
    await ch.command({ query: "ALTER TABLE cges_events DROP COLUMN platform" });
    await ch.insert({
      table: "cges_events",
      format: "JSONEachRow",
      values: [
        {
          agent_id: globalThis.crypto.randomUUID(),
          event_id: globalThis.crypto.randomUUID(),
          class_uid: 1007,
          activity_id: 1,
          process_pid: 4242,
          process_uid: "",
          process_name: "platform-probe.exe",
          time: "2026-12-31 12:00:00.000000000",
        },
      ],
    });
  });
  await bootstrapChDatabase(config, THROWAWAY_DB);
  expect(await text(column)).toBe(EXPECTED);
  expect(await text("SELECT platform FROM cges_events")).toBe("windows");

  const before = await text("SHOW CREATE TABLE cges_events");
  await bootstrapChDatabase(config, THROWAWAY_DB);
  expect(await text("SHOW CREATE TABLE cges_events")).toBe(before);
});
