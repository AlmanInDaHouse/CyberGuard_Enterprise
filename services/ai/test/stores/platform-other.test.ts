import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { readNewEvents } from "../../src/reader/events.js";
import { clickHouse } from "./helpers/backends.js";
import { Whole, sleep } from "./program-kit.js";
import {
  DAY,
  type EventRow,
  Kit,
  SECOND,
  chTime,
  connectionRow,
  logonRow,
  newOrg,
  processRow,
  testReadEvent,
} from "./reader-kit.js";

// SPEC-042 platform_ac_007 (the AI leaves Linux out), the reader's half: §Data contracts §6. An event
// whose platform is not `windows` reads `not_rated`, `other_platform`; the filter is not asked about
// it, and nothing of it is written, kept or sent. The dashboard's half is
// `platform-ac-007-ai-words.test.tsx`.

/** A logon of Linux as ingest stores it (§Data contracts §4), by SSH or with sudo. */
const linuxLogon = (e: { org: string; agent: string; arrived: number }, more: object = {}) =>
  ({
    ...logonRow(e),
    platform: "linux",
    user_uid: "1000",
    user_name: "platform.linux",
    user_domain: "-",
    logon_type_id: 10,
    status_id: 2,
    auth_protocol: "password",
    src_ip: "192.0.2.99",
    src_hostname: "",
    logon_service: "ssh",
    logon_outcome: "wrong_credential",
    ...more,
  }) as EventRow;

describe("platform_ac_007: the batch", () => {
  let kit: Kit;
  beforeAll(async () => {
    kit = await Kit.start(inject("stores"));
  });
  afterAll(async () => {
    await kit?.stop();
  });

  /** An org whose function went on three days ago. */
  const orgOn = async (): Promise<string> => {
    const org = newOrg();
    await kit.switch(org, kit.clock - 3 * DAY);
    return org;
  };

  /** What the reader keeps of the org's texts, but for their ids and what differs by the clock. */
  const kept = async (org: string) =>
    (await kit.texts(org)).map((t) => [t.event_id, t.text, t.state, t.arrived_at.getTime()]);

  test("platform_ac_007: those of linux read other_platform, with no text, map or act, and those of windows get what they get without the others", async () => {
    const [mixed, alone] = [await orgOn(), await orgOn()];
    const [windows, linux, other] = [randomUUID(), randomUUID(), randomUUID()];
    const arrived = kit.clock - 60 * SECOND;
    const ofWindows = (org: string, ids: string[]): EventRow[] => {
      const e = { org, agent: windows };
      return [
        // The same person's logon as the Linux one that came before it: never seen here.
        logonRow({ ...e, id: ids[0], arrived: arrived + 10, user: "platform.linux" }),
        processRow({ ...e, id: ids[1], arrived: arrived + 20, line: "notepad.exe a.txt" }),
        processRow({ ...e, id: ids[2], arrived: arrived + 30, line: "notepad.exe cut", cut: true }),
        connectionRow({ ...e, id: ids[3], arrived: arrived + 40 }),
      ];
    };
    const ids = Array.from({ length: 4 }, () => randomUUID());
    const ofLinux = [
      linuxLogon({ org: mixed, agent: linux, arrived: kit.clock - 2 * DAY }),
      linuxLogon({ org: mixed, agent: linux, arrived }),
      linuxLogon(
        { org: mixed, agent: linux, arrived: arrived + 25 },
        { logon_service: "sudo", logon_outcome: "", logon_target_user: "platform.target" },
      ),
      // No agent may send it, and the reader does not count on that.
      { ...processRow({ org: mixed, agent: other, arrived: arrived + 35 }), platform: "other" },
    ];
    await kit.store([...ofLinux, ...ofWindows(mixed, ids)]);
    await kit.store(ofWindows(alone, ids));

    const asked: AiEvent[] = [];
    const reads = await kit.read(mixed, {
      readEvent: (org, event) => {
        asked.push(event);
        return testReadEvent(org, event);
      },
    });
    await kit.read(alone);

    expect(reads[0]).toMatchObject({ events: 8, marks: 8, texts: 3 });
    expect(reads[0]?.notRated).toEqual({ other_platform: 4, cut: 1 });
    for (const row of ofLinux) {
      expect(await kit.mark(mixed, row)).toMatchObject({
        state: "not_rated",
        reason: "other_platform",
        text_id: null,
      });
    }
    // The filter was asked about Windows' four alone.
    expect(asked).toHaveLength(4);
    expect(asked.map((e) => e.user_uid ?? e.process_user_uid ?? null)).not.toContain("1000");

    // What is kept of the two orgs is the same, the facts of each text among it.
    expect(await kept(mixed)).toEqual(await kept(alone));
    const marksOf = async (org: string) =>
      (await kit.marks(org))
        .filter((m) => m.agent_id === windows)
        .map((m) => [m.event_id, m.state, m.reason]);
    expect(await marksOf(mixed)).toEqual(await marksOf(alone));

    const count = async (what: string) =>
      (await kit.super.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${what}`, [mixed]))
        .rows[0]?.n;
    expect(await count("ai.maps WHERE org_id = $1")).toBe(3);
    expect(await count("ai.acts WHERE org_id = $1")).toBe(3);
    const acts = await kit.super.query(
      "SELECT DISTINCT agent_id::text AS agent FROM ai.acts WHERE org_id = $1",
      [mixed],
    );
    expect(acts.rows).toEqual([{ agent: windows }]);
    for (const table of ["texts", "maps", "event_marks", "acts"]) {
      expect(await count(`ai.${table} t WHERE org_id = $1 AND t::text ~ '192.0.2.99'`)).toBe(0);
    }
  });

  test("platform_ac_007: one of linux sent again keeps its reason and its first arrival", async () => {
    const org = await orgOn();
    const arrived = kit.clock - 60 * SECOND;
    const event = linuxLogon({ org, agent: randomUUID(), arrived });
    await kit.store([event]);
    await kit.read(org);
    await kit.store([{ ...event, arrived_at: chTime(kit.clock - 30 * SECOND) }]);
    await kit.read(org);
    const marks = await kit.marks(org);
    expect(marks).toHaveLength(1);
    expect(marks[0]).toMatchObject({ state: "not_rated", reason: "other_platform" });
    expect(marks[0]?.arrived_at.getTime()).toBe(arrived);
  });

  test("platform_ac_007: the read gives the platform beside the event and never in it, where the filter would have it", async () => {
    const org = newOrg();
    const e = { org, agent: randomUUID(), arrived: kit.clock - 60 * SECOND };
    await kit.store([processRow(e), linuxLogon({ ...e, arrived: e.arrived + 1 })]);
    const { events } = await readNewEvents(kit.deps.ch, org, {
      arrivedAt: chTime(e.arrived - SECOND),
      eventId: "00000000-0000-0000-0000-000000000000",
    });
    expect(events.map((x) => x.platform)).toEqual(["windows", "linux"]);
    for (const { event } of events) expect(event).not.toHaveProperty("platform");
  });
});

describe("platform_ac_007: the view of the version before", () => {
  const BEFORE = "cyberguard_ai_before";
  let whole: Whole;
  const admin = async (...queries: string[]) => {
    const client = clickHouse(inject("stores"), "cg_admin");
    try {
      for (const query of queries) await client.command({ query });
    } finally {
      await client.close();
    }
  };
  beforeAll(async () => {
    whole = await Whole.start(inject("stores"));
    await admin(
      `CREATE DATABASE IF NOT EXISTS ${BEFORE}`,
      `CREATE OR REPLACE VIEW ${BEFORE}.cges_events DEFINER = cg_admin SQL SECURITY DEFINER
         AS SELECT * EXCEPT (platform) FROM cyberguard.cges_events`,
      `GRANT SELECT ON ${BEFORE}.cges_events TO cg_ai`,
    );
  });
  afterAll(async () => {
    await whole?.stop();
    await admin(
      `REVOKE SELECT ON ${BEFORE}.cges_events FROM cg_ai`,
      `DROP DATABASE IF EXISTS ${BEFORE}`,
    );
  });

  test("platform_ac_007: with no column platform in it, the reader ends with one line that names it, and marks nothing", async () => {
    const org = await whole.org();
    await whole.kit.store([
      processRow({ org, agent: randomUUID(), arrived: Date.now() - 10 * SECOND }),
    ]);
    const program = whole.spawn({ AI_CH_DB: BEFORE });
    const end = await Promise.race([program.ended(), sleep(60 * SECOND).then(() => "it runs on")]);
    expect(end).toBe(1);
    expect(program.err).toMatch(
      /^cg-ai: fatal: the view cges_events of AI_CH_DB lacks the column platform \(\d+\)[^\n]*\n$/,
    );
    expect(await whole.kit.marks(org)).toEqual([]);
    expect(whole.vendor.requests).toEqual([]);
  });
});
