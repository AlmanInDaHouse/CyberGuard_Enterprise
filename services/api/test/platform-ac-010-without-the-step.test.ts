import type { ClickHouseClient } from "@clickhouse/client";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type BundleApi,
  UNKNOWN_IDENTIFIER,
  bundleApi,
  inBundle,
} from "./helpers/bundle-clickhouse.js";
import {
  type ExplorerApp,
  HOUR,
  type Role,
  chClient,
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

// SPEC-042 platform_ac_010, part C, the api's half: §Operational §6, *Without C's*, as the Amendment
// 2027-01-01 (point 2) says it whole. On a server already installed the migrations give the table a
// Linux logon's three columns, and the api's view goes on without them until its step has run. Until
// then a search and a host's timeline, which an incident's *Timeline* is, answer 503 to every role, a
// viewer's too, whose query reads the service and the outcome; and the same api answers once the step
// has run. `deploy/docker/test/upgrade.test.mjs` runs the step itself over a stack, and asks as an
// admin, and for a search alone.

const ORG = `step-010-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-12-31T10:00:00.000Z";
const AGENT = globalThis.crypto.randomUUID();
const EVENT = globalThis.crypto.randomUUID();
const ROUTES = ["/v1/events", "/v1/events/timeline"] as const;
const ROLES: Role[] = ["viewer", "analyst", "admin"];
const THREE = ["logon_service", "logon_outcome", "logon_target_user"];

/** The statement of the bundle's that makes the api's view, here over the one that is there. */
const VIEW = inBundle(
  "clickhouse/initdb/10-users.sh",
  /^(CREATE VIEW IF NOT EXISTS cyberguard_api\.cges_events \([\s\S]*?\nFROM cyberguard\.cges_events);$/m,
).replace("CREATE VIEW IF NOT EXISTS", "CREATE OR REPLACE VIEW");
/** The same as the version before made it. */
const OLDER_VIEW = VIEW.replace(
  `,\n  ${THREE.map((column) => `${column} String`).join(", ")}\n`,
  "\n",
).replace(`,\n  ${THREE.join(", ")}\n`, "\n");

let config: Config;
let bundle: BundleApi;
let admin: ClickHouseClient;
let reader: ClickHouseClient;
let app: ExplorerApp;

/** Run the bundle's `statement` in the suite's ClickHouse, with this run's names. */
const run = (statement: string) =>
  admin.command({
    query: bundle.named(statement.replace(/\bcyberguard\b/g, config.API_CH_DB)),
  });

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(config, [
    {
      eventId: EVENT,
      agentId: AGENT,
      orgId: ORG,
      time: chTime(FROM),
      classUid: 3002,
      platform: "linux",
      userUid: "1000",
      userName: "made.up",
      userDomain: "-",
      statusId: 1,
      logonTypeId: 99,
      authProtocol: "-",
      logonService: "sudo",
      logonTargetUser: "made.up.admin",
    },
  ]);
  admin = chClient(config);
  bundle = await bundleApi(config);
  reader = bundle.reader();
  app = await explorerApp(config, { over: { ch: reader } });
});

afterAll(async () => {
  await app?.close();
  await reader?.close();
  await bundle?.drop();
  await admin?.close();
});

/** What `role` gets from `route`, and the code with which ClickHouse refused its query, or 0. */
async function asks(role: Role, route: (typeof ROUTES)[number]) {
  const { token, userId } = await session(config, role, ORG);
  const res = await get(app.app, token, route, {
    from: FROM,
    to: isoAt(FROM, HOUR),
    agent_id: AGENT,
  });
  const [row] = await eventRowsOf(config, userId);
  const logged = await queryLogOf(config, String(row?.correlation_id));
  return { status: res.statusCode, body: res.json(), code: logged.at(-1)?.exception_code };
}

test("platform_ac_010: without the step of the api's view a search and a timeline are 503 to every role, a viewer's too, and with it they answer with no restart", async () => {
  for (const column of THREE) expect(OLDER_VIEW).not.toContain(column);
  await run(OLDER_VIEW);
  await run(`REVOKE SELECT(${THREE.join(", ")}) ON cyberguard.cges_events FROM cg_api_view`);
  for (const role of ROLES) {
    for (const route of ROUTES) {
      expect(await asks(role, route), `${role} ${route}`).toEqual({
        status: 503,
        body: { error: "unavailable" },
        code: Number(UNKNOWN_IDENTIFIER),
      });
    }
  }

  await run(`GRANT SELECT(${THREE.join(", ")}) ON cyberguard.cges_events TO cg_api_view`);
  await run(VIEW);
  for (const role of ROLES) {
    for (const route of ROUTES) {
      const { status, body, code } = await asks(role, route);
      expect({ status, code }, `${role} ${route}`).toEqual({ status: 200, code: 0 });
      expect(idsOf(body), `${role} ${route}`).toEqual([EVENT]);
    }
  }
});
