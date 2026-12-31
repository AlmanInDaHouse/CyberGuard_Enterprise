import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { issueToken } from "./helpers/db.js";
import { EVENT_TEXTS, storedRows, wireEvents } from "./helpers/platform.js";
import { type RenewHarness, agentRow, errorOf, startRenewHarness } from "./helpers/renew.js";
import { channelRow, commandState, heartbeat } from "./helpers/response.js";
import {
  type AgentIdentity,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./helpers/test-client.js";

// SPEC-042 platform_ac_006 (a platform it does not know), part A, with §Data contracts §3's row of
// `linux` until part B and §Operational §1's order of the checks. An agent that enrolls with any
// text but `windows` or `linux` is `other`: its heartbeats are taken and move its `last_seen`, and a
// request of its with an event is refused whole, with the reason in the log and nothing of the
// event. The check comes after the signature and before anything is written.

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

const lastSeen = async (identity: AgentIdentity): Promise<number | undefined> =>
  ((await agentRow(config, identity.agentId))?.last_seen as Date | null)?.getTime();

/** The agent's refusals in the log. */
const refusals = (identity: AgentIdentity) =>
  harness.logs.filter(
    (line) => line.reason === "event_not_of_platform" && line.agent_id === identity.agentId,
  );

/** Asserts that the agent is heard, and that each event of Windows' is refused as `platform`'s. */
async function heardAndRefused(identity: AgentIdentity, platform: string): Promise<void> {
  const row = await agentRow(config, identity.agentId);
  expect(row).toMatchObject({ enrolled_platform: platform, last_seen: null });

  expect((await heartbeat(harness, identity)).status).toBe(200);
  const first = await lastSeen(identity);
  expect(first).toBeDefined();
  // A list with nothing in it is a heartbeat with no events.
  expect((await heartbeat(harness, identity, { events: [] })).status).toBe(200);
  const heard = await lastSeen(identity);
  // It moved: the database clock of a development host may step back.
  expect(heard).not.toBe(first);

  const events = wireEvents();
  for (const event of events) {
    expect(
      await heartbeat(harness, identity, { events: [event] }),
      `${platform}, ${event.class_uid}`,
    ).toEqual({ status: 400, body: { error: "invalid_request" } });
  }
  expect(await storedRows(config, "cges_events", identity.agentId)).toEqual([]);
  expect(await storedRows(config, "heartbeats", identity.agentId)).toHaveLength(2);
  expect(await lastSeen(identity)).toBe(heard);

  const lines = refusals(identity);
  expect(lines).toEqual(
    events.map((event) =>
      expect.objectContaining({
        level: 40,
        msg: "heartbeat rejected",
        class_uid: event.class_uid,
        platform,
        response_status: 400,
      }),
    ),
  );
  const logged = JSON.stringify(lines);
  for (const text of [...EVENT_TEXTS, ...events.map((e) => e.event_id)]) {
    expect(logged, text).not.toContain(text);
  }
}

test.each([
  ["macos", "macos"],
  ["Windows, with a capital", "Windows"],
  ["a space", " "],
  ["300 characters", "w".repeat(300)],
])(
  "platform_ac_006: an agent that enrolls as %s is other: seen alive, and any event refused",
  async (_name, text) => {
    await heardAndRefused(await enrolledAs(text), "other");
  },
);

test("platform_ac_006: an agent that enrolls as linux is seen alive, and until part B any event of its is refused", async () => {
  await heardAndRefused(await enrolledAs("linux"), "linux");
});

test("platform_ac_006: a refused request writes nothing of the response channel, and spends its nonce", async () => {
  const identity = await enrolledAs("macos");
  const post = (envelope: Record<string, unknown>, tamperSignature = false) =>
    postHeartbeat(harness.heartbeatUrl, {
      caCertPem: harness.caCertPem,
      identity,
      envelope,
      tamperSignature,
    });
  const withEvent = () =>
    buildSignedEnvelope(identity, {
      events: wireEvents(),
      body: { command_state: commandState({ last_sequence: 7 }) },
    });

  const envelope = await withEvent();
  const refused = await post(envelope);
  expect([refused.status, errorOf(refused)]).toEqual([400, "invalid_request"]);
  expect((await channelRow(harness.services.pool, identity.agentId)).command_sequence).toBeNull();
  const again = await post(envelope);
  expect([again.status, errorOf(again)]).toEqual([409, "replay"]);

  // The agent is known first: a request it did not sign is not told what its platform may send.
  const forged = await post(await withEvent(), true);
  expect([forged.status, errorOf(forged)]).toEqual([401, "bad_signature"]);
  expect(refusals(identity)).toHaveLength(1);
});
