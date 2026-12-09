import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { issueToken } from "./helpers/db.js";
import {
  type RenewAnswer,
  type RenewHarness,
  ageAgentCert,
  buildRenewRequest,
  errorOf,
  postRenew,
  startRenewHarness,
  withPair,
} from "./helpers/renew.js";
import {
  type AgentIdentity,
  type HeartbeatResult,
  buildSignedEnvelope,
  enroll,
  generateKeyPair,
  postHeartbeat,
} from "./helpers/test-client.js";

// SPEC-025 renew_ac_014 (an answer's framing) [server], its Amendment 2026-12-09, point 3. A
// renewal's `200`, a renewal's `409 renewal_not_due`, a heartbeat's `200` and a heartbeat's
// `403 agent_superseded` each carry a `Content-Length` equal to the body's length and no
// `Transfer-Encoding`: the agent decodes no chunked body (§Data contracts §2).

let config: Config;
let harness: RenewHarness;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
});

afterAll(async () => {
  await harness?.close();
});

function expectFramed(res: HeartbeatResult): void {
  expect(res.transferEncoding, res.bodyText).toBeUndefined();
  expect(res.contentLength, res.bodyText).toBe(String(res.bodyBytes));
  expect(res.bodyBytes, res.bodyText).toBeGreaterThan(0);
}

async function heartbeat(identity: AgentIdentity) {
  return postHeartbeat(harness.heartbeatUrl, {
    caCertPem: harness.caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity),
  });
}

async function renew(
  identity: AgentIdentity,
  newKeys: Awaited<ReturnType<typeof generateKeyPair>>,
) {
  return postRenew(harness.heartbeatUrl, {
    caCertPem: harness.caCertPem,
    identity,
    envelope: await buildRenewRequest(identity, newKeys),
  });
}

test("renew_ac_014: a renewal's 200 and 409, and a heartbeat's 200 and 403, carry a Content-Length and no Transfer-Encoding", async () => {
  const enrolled = await enroll(harness.enrollUrl, await issueToken(config));

  const accepted = await heartbeat(enrolled);
  expect(accepted.status, accepted.bodyText).toBe(200);
  expectFramed(accepted);

  // 90 days left: not due.
  const notDue = await renew(enrolled, await generateKeyPair());
  expect(notDue.status, notDue.bodyText).toBe(409);
  expect(errorOf(notDue)).toBe("renewal_not_due");
  expectFramed(notDue);

  const old = await ageAgentCert(config, harness.ca, enrolled, 45);
  const newKeys = await generateKeyPair();
  const renewed = await renew(old, newKeys);
  expect(renewed.status, renewed.bodyText).toBe(200);
  expectFramed(renewed);

  // The first heartbeat under the new certificate makes it the agent's; the old one is then
  // superseded.
  const fresh = await withPair(
    old,
    (JSON.parse(renewed.bodyText) as RenewAnswer).client_certificate,
    newKeys,
  );
  const promoted = await heartbeat(fresh);
  expect(promoted.status, promoted.bodyText).toBe(200);
  const superseded = await heartbeat(old);
  expect(superseded.status, superseded.bodyText).toBe(403);
  expect(errorOf(superseded)).toBe("agent_superseded");
  expectFramed(superseded);
});
