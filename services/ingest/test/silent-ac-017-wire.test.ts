import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { z } from "zod";
import type { Config } from "../src/config.js";
import { OuterEnvelopeSchema } from "../src/schemas.js";
import { getCgesEvents, getHeartbeats } from "./helpers/db.js";
import { type RenewHarness, processEvent, startRenewHarness } from "./helpers/renew.js";
import { enrolled, heartbeat } from "./helpers/response.js";
import { hostState, silenceColumnsOf } from "./helpers/silence.js";
import { buildSignedEnvelope, generateKeyPair } from "./helpers/test-client.js";

// silent_ac_017 — SPEC-036 Amendment 2026-12-25 §1: `host_state` is optional, and one of another
// form is logged at `warn` and taken as absent: neither refuses the request or its events.

let config: Config;
let harness: RenewHarness;
let pool: pg.Pool;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
  pool = harness.services.pool;
});
afterAll(async () => {
  await harness?.close();
});

const dropped = (from: number) =>
  harness.logs.slice(from).filter((l) => l.msg === "host state dropped");

describe("silent_ac_017 — the wire", () => {
  test("a body without the member is accepted as before, and says nothing", async () => {
    const identity = await enrolled(harness, config);
    const from = harness.logs.length;
    expect(await heartbeat(harness, identity)).toEqual({ status: 200, body: { status: "ok" } });
    expect(await silenceColumnsOf(pool, identity.agentId)).toMatchObject({
      host_kind: null,
      leaving: null,
    });
    expect(dropped(from)).toEqual([]);
  });

  test("a member's own members that this server does not know are ignored", async () => {
    const identity = await enrolled(harness, config);
    const from = harness.logs.length;
    const state = { ...hostState({ kind: "server", leaving: "stop" }), battery: 12 };
    expect(
      (await heartbeat(harness, identity, { body: { host_state: state, another_member: [1] } }))
        .status,
    ).toBe(200);
    expect(await silenceColumnsOf(pool, identity.agentId)).toMatchObject({
      host_kind: "server",
      leaving: "stop",
    });
    expect(dropped(from)).toEqual([]);
  });

  test.each<[string, unknown]>([
    ["null", null],
    ["a string", "server"],
    ["a list", [hostState()]],
    ["another kind", { ...hostState(), kind: "laptop" }],
    ["no kind", { windows_seconds: 1, agent_seconds: 1 }],
    ["another goodbye", { ...hostState(), leaving: "crash-of-DC-01" }],
    ["a goodbye that is null", { ...hostState(), leaving: null }],
    ["a count that is text", { ...hostState(), windows_seconds: "60" }],
    ["a negative count", { ...hostState(), agent_seconds: -1 }],
    ["a count with a fraction", { ...hostState(), agent_seconds: 1.5 }],
    ["a count past 2^53 - 1", { ...hostState(), windows_seconds: 2 ** 53 }],
    ["no count", { kind: "server", windows_seconds: 1 }],
  ])("one of another form (%s) is logged and taken as absent", async (_name, state) => {
    const identity = await enrolled(harness, config);
    const { agentId } = identity;
    const first = hostState({ kind: "server", leaving: "suspend" });
    await heartbeat(harness, identity, { body: { host_state: first } });
    const from = harness.logs.length;
    const answer = await heartbeat(harness, identity, {
      events: [processEvent(globalThis.crypto.randomUUID())],
      body: { host_state: state },
    });
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    expect(await getHeartbeats(config, agentId)).toHaveLength(2);
    expect(await getCgesEvents(config, agentId)).toHaveLength(1);
    // As a body without it: the kind it had, and no goodbye.
    expect(await silenceColumnsOf(pool, agentId)).toMatchObject({
      host_kind: "server",
      leaving: null,
    });
    const lines = dropped(from);
    expect(lines).toEqual([
      expect.objectContaining({ level: 40, agent_id: agentId, reason: "malformed_host_state" }),
    ]);
    expect(JSON.stringify(lines)).not.toMatch(/laptop|DC-01/);
  });

  test("the schema before this one accepts the new body, and drops the member", async () => {
    // The body's schema as it was, `host_state` taken out of it; what is left is the same object.
    const identity = {
      agentId: globalThis.crypto.randomUUID(),
      keyPair: await generateKeyPair(),
      certPem: "",
      keyPkcs8Pem: "",
    };
    const envelope = await buildSignedEnvelope(identity, {
      body: { host_state: hostState({ leaving: "shutdown" }) },
    });
    const inner = OuterEnvelopeSchema.shape.body;
    const { host_state: _new, ...shape } = inner.shape;
    const before = z.object({ ...OuterEnvelopeSchema.shape, body: z.object(shape) });
    const parsed = before.safeParse(envelope);
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
    expect(parsed.data?.body).not.toHaveProperty("host_state");
    expect(OuterEnvelopeSchema.parse(envelope).body.host_state).toEqual(
      hostState({ leaving: "shutdown" }),
    );
  });
});
