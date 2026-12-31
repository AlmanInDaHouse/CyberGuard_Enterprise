import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type WireEvent,
  enrolledAs,
  refusedWhole,
  sshLogon,
  storedRows,
  sudoUse,
  wireEvents,
} from "./helpers/platform.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { heartbeat } from "./helpers/response.js";
import type { AgentIdentity } from "./helpers/test-client.js";

// SPEC-042 platform_ac_003 (the user, by platform), part B: §Data contracts §3's rows of `windows`
// and `linux`, and §4's user. An account of Linux is its number, its name, or both; one of Windows
// is a SID. What an agent's platform may not send refuses its whole request, with the reason in the
// log and nothing of the event.

let config: Config;
let harness: RenewHarness;
let windows: AgentIdentity;
let linux: AgentIdentity;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
  // Two agents whose every request is refused: nothing of theirs is ever stored.
  windows = await enrolledAs(harness, config, "windows");
  linux = await enrolledAs(harness, config, "linux");
});

afterAll(async () => {
  await harness?.close();
});

const user = (uid: string, name: string) => ({ uid, name, domain: "-" });

/** The four forms of §4's user: whole, root's, of a directory by SSH, and of one by sudo. */
const USERS: [string, () => WireEvent][] = [
  ["1000 and a name", () => sshLogon({ user: user("1000", "platform.linux") })],
  ["0 and a name", () => sshLogon({ user: user("0", "root") })],
  ["- and a name", () => sshLogon({ user: user("-", "platform.linux") })],
  ["1000 and -", () => sudoUse({ user: user("1000", "-") })],
];

test("platform_ac_003: from linux, each of the four users is stored as sent, and so is one with neither", async () => {
  const identity = await enrolledAs(harness, config, "linux");
  const events = [
    ...USERS.map(([, event]) => event()),
    sudoUse({ user: user("-", "-") }),
    // The last number that an account can have.
    sshLogon({ user: user("4294967294", "platform.linux") }),
  ];
  expect(await heartbeat(harness, identity, { events })).toEqual({
    status: 200,
    body: { status: "ok" },
  });
  const rows = new Map(
    (await storedRows(config, "cges_events", identity.agentId)).map((r) => [r.event_id, r]),
  );
  expect(
    events.map((e) => {
      const row = rows.get(e.event_id);
      return [row?.platform, row?.class_uid, row?.user_uid, row?.user_name, row?.user_domain];
    }),
  ).toEqual([
    ["linux", 3002, "1000", "platform.linux", "-"],
    ["linux", 3002, "0", "root", "-"],
    ["linux", 3002, "-", "platform.linux", "-"],
    ["linux", 3002, "1000", "-", "-"],
    ["linux", 3002, "-", "-", "-"],
    ["linux", 3002, "4294967294", "platform.linux", "-"],
  ]);
});

test.each(USERS)(
  "platform_ac_003: from windows, the logon of Linux with the user %s is refused, with the good events beside it",
  async (_name, event) => {
    const line = await refusedWhole(harness, config, windows, [...wireEvents(), event()]);
    expect(line).toMatchObject({
      level: 40,
      agent_id: windows.agentId,
      reason: "event_not_of_platform",
      class_uid: 3002,
      platform: "windows",
      response_status: 400,
    });
  },
);

test("platform_ac_003: from windows, a logon of Windows' own form with a user of digits alone is refused", async () => {
  const [process, , accepted, refused] = wireEvents() as [
    WireEvent,
    WireEvent,
    WireEvent,
    WireEvent,
  ];
  for (const logon of [accepted, refused]) {
    const line = await refusedWhole(harness, config, windows, [
      process,
      { ...logon, user: { ...(logon.user as object), uid: "1000" } },
    ]);
    expect(line).toMatchObject({
      reason: "event_not_of_platform",
      class_uid: 3002,
      platform: "windows",
    });
  }
});

test.each([
  ["a SID", "S-1-5-21-1-2-3-1042"],
  ["a leading zero", "01000"],
  ["4294967295", "4294967295"],
  ["eleven digits", "10000000000"],
  ["a sign", "+1000"],
  ["nothing", ""],
])(
  "platform_ac_003: from linux, a logon whose user is %s is refused, with the good one beside it",
  async (_name, uid) => {
    const line = await refusedWhole(harness, config, linux, [
      sshLogon(),
      sshLogon({ user: user(uid, "platform.linux") }),
    ]);
    // The form refuses it, before anybody asks whose agent it is.
    expect(line).toMatchObject({ level: 40, reason: "invalid_request", response_status: 400 });
  },
);

test("platform_ac_003: from linux, a process, a connection and a logon of Windows' two shapes are refused, with the good one beside each", async () => {
  for (const event of wireEvents()) {
    const line = await refusedWhole(harness, config, linux, [sshLogon(), event]);
    expect(line).toMatchObject({
      level: 40,
      agent_id: linux.agentId,
      reason: "event_not_of_platform",
      class_uid: event.class_uid,
      platform: "linux",
      response_status: 400,
    });
  }
});
