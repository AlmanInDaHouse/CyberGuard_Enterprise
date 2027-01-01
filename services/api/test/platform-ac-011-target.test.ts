import type { ClickHouseClient } from "@clickhouse/client";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type BundleApi, bundleApi } from "./helpers/bundle-clickhouse.js";
import {
  type EventRow,
  type ExplorerApp,
  HOUR,
  MINUTE,
  type Role,
  auditRowsOf,
  chTime,
  eventRowsOf,
  explorerApp,
  get,
  idsOf,
  insertEvents,
  isoAt,
  queryLogOf,
  session,
} from "./helpers/explorer.js";

// SPEC-042 platform_ac_011 (who reads the account that sudo turned into), part C: §Data contracts §7.
// A row of the explorer, and of a host's timeline, which an incident's *Timeline* is, has the service,
// the outcome and the target of a Linux logon, `null` when they do not apply. An analyst and an admin
// read the target in both; a viewer gets `null`, and the query that ClickHouse logged does not name the
// column. No row says the event's platform, and no parameter asks for any of the four.
//
// Over the suite's ClickHouse user, and over the api's own as the bundle makes it, which reads the view
// (`deploy/docker/clickhouse/initdb/10-users.sh`): without the three columns there, each search is a 503.

const ORG = `target-011-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-12-31T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const ROUTES = ["/v1/events", "/v1/events/timeline"] as const;

const eventId = () => globalThis.crypto.randomUUID();
const E = {
  sudo: eventId(),
  sudoRefused: eventId(),
  ssh: eventId(),
  sshRefused: eventId(),
  windows: eventId(),
  start: eventId(),
  connection: eventId(),
};

/** A Linux logon's columns, as ingest stores them (§Data contracts §4). */
const linux = (over: Partial<EventRow>): Partial<EventRow> => ({
  classUid: 3002,
  platform: "linux",
  userUid: "1000",
  userName: "made.up",
  userDomain: "-",
  statusId: 1,
  ...over,
});
const SSH = {
  logonService: "ssh",
  logonTypeId: 10,
  authProtocol: "publickey",
  authProtocolId: 99,
  srcIp: "203.0.113.24",
};
const SUDO = { logonService: "sudo", logonTypeId: 99, authProtocol: "-" };

const ROWS: Record<keyof typeof E, Partial<EventRow>> = {
  sudo: linux({ ...SUDO, logonTargetUser: "made.up.admin" }),
  sudoRefused: linux({
    ...SUDO,
    statusId: 2,
    logonOutcome: "not_allowed",
    logonTargetUser: "<withheld>",
  }),
  ssh: linux(SSH),
  sshRefused: linux({
    ...SSH,
    userUid: "-",
    userName: "<withheld>",
    statusId: 2,
    logonOutcome: "no_such_account",
    authProtocol: "password",
  }),
  windows: {
    classUid: 3002,
    userUid: "S-1-5-21-9-9-9-1001",
    userName: "made.up",
    userDomain: "LAB",
    statusId: 1,
    logonTypeId: 3,
  },
  start: { classUid: 1007, processPid: 700, processName: "probe.exe" },
  connection: { classUid: 4001, dstIp: "198.51.100.7", dstPort: 443 },
};

/** §7's three members of each row, for whoever may read the target. */
const MEMBERS: Record<keyof typeof E, [string | null, string | null, string | null]> = {
  sudo: ["sudo", null, "made.up.admin"],
  sudoRefused: ["sudo", "not_allowed", "<withheld>"],
  ssh: ["ssh", null, null],
  sshRefused: ["ssh", "no_such_account", null],
  windows: [null, null, null],
  start: [null, null, null],
  connection: [null, null, null],
};

let config: Config;
let bundle: BundleApi;
let reader: ClickHouseClient;
const apps: Record<string, ExplorerApp> = {};

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(
    config,
    (Object.keys(E) as (keyof typeof E)[]).map((name, i) => ({
      eventId: E[name],
      agentId: AGENT,
      orgId: ORG,
      time: chTime(isoAt(FROM, (i + 1) * MINUTE)),
      classUid: 0,
      ...ROWS[name],
    })),
  );
  bundle = await bundleApi(config);
  reader = bundle.reader();
  apps["the suite's user"] = await explorerApp(config);
  apps["the bundle's cg_api"] = await explorerApp(config, { over: { ch: reader } });
});

afterAll(async () => {
  for (const app of Object.values(apps)) await app.close();
  await reader?.close();
  await bundle?.drop();
});

/** A page of every event as `role` reads it from `route`, and the query that ClickHouse logged. */
async function readAs(app: ExplorerApp, role: Role, route: (typeof ROUTES)[number]) {
  const { token, userId } = await session(config, role, ORG);
  const res = await get(app.app, token, route, { from: FROM, to: TO, agent_id: AGENT });
  expect(res.statusCode, `${role} ${route}: ${res.body}`).toBe(200);
  const items = (res.json() as { items: Record<string, unknown>[] }).items;
  expect(idsOf(res.json()).sort()).toEqual(Object.values(E).sort());
  const [row] = await eventRowsOf(config, userId);
  const finished = (await queryLogOf(config, String(row?.correlation_id))).filter(
    (r) => r.type === "QueryFinish",
  );
  expect(finished, `${role} ${route}`).toHaveLength(1);
  return { rows: new Map(items.map((e) => [e.event_id, e])), query: finished[0] };
}

const asked = (query: { query: string; columns: string[] } | undefined, column: string) => ({
  named: query?.query.includes(column),
  read: query?.columns.some((c) => c.endsWith(`.${column}`)),
});

describe.each(["the suite's user", "the bundle's cg_api"])("as %s", (reads) => {
  const app = () => apps[reads] as ExplorerApp;

  test.each(["analyst", "admin"] as Role[])(
    "platform_ac_011: an %s reads the service, the outcome and the target, in the explorer and in the timeline",
    async (role) => {
      for (const route of ROUTES) {
        const { rows, query } = await readAs(app(), role, route);
        for (const [name, members] of Object.entries(MEMBERS)) {
          const row = rows.get(E[name as keyof typeof E]);
          expect(
            [row?.logon_service, row?.logon_outcome, row?.logon_target_user],
            `${route} ${name}`,
          ).toEqual(members);
        }
        expect(asked(query, "logon_target_user"), route).toEqual({ named: true, read: true });
      }
    },
  );

  test("platform_ac_011: a viewer gets null for the target and reads the other two, and the query does not name the column", async () => {
    for (const route of ROUTES) {
      const { rows, query } = await readAs(app(), "viewer", route);
      for (const [name, [service, outcome]] of Object.entries(MEMBERS)) {
        const row = rows.get(E[name as keyof typeof E]);
        expect(
          [row?.logon_service, row?.logon_outcome, row?.logon_target_user],
          `${route} ${name}`,
        ).toEqual([service, outcome, null]);
      }
      // The number alone, as the SID alone of a logon of Windows.
      expect(rows.get(E.sudo), route).toMatchObject({
        user_uid: "1000",
        user_name: null,
        user_domain: null,
      });
      expect(asked(query, "logon_target_user"), route).toEqual({ named: false, read: false });
      expect(asked(query, "logon_service"), route).toEqual({ named: true, read: true });
    }
  });

  test("SPEC-042 §7: no answer says an event's platform, and the query does not ask for it", async () => {
    for (const route of ROUTES) {
      const { rows, query } = await readAs(app(), "admin", route);
      for (const row of rows.values()) expect(Object.keys(row)).not.toContain("platform");
      expect(asked(query, "platform"), route).toEqual({ named: false, read: false });
    }
  });
});

test.each(["platform", "logon_service", "logon_outcome", "logon_target_user"])(
  "SPEC-042 §7: no filter is added: a search with %s is a 400 that runs no query",
  async (param) => {
    const { token, userId } = await session(config, "admin", ORG);
    const res = await get(apps["the suite's user"]?.app as ExplorerApp["app"], token, ROUTES[0], {
      from: FROM,
      to: TO,
      [param]: "linux",
    });
    expect(res.statusCode, res.body).toBe(400);
    expect(res.json()).toEqual({ error: "bad_request" });
    expect(await auditRowsOf(config, userId)).toEqual([]);
  },
);
