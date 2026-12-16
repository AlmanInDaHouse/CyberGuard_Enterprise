import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { sendFailureCode } from "../src/notify/errors.js";
import { enrollTestAgent, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";
import { seedOfficeSpawn } from "./helpers/soar.js";
import { relayPki } from "./helpers/tls-cert.js";
import {
  type CarrierOptions,
  type WebhookListener,
  closedPort,
  silentListener,
  webhookCarrier,
  webhookListener,
} from "./helpers/webhook.js";

// SPEC-014 Amendment 2026-12-15 notify_ac_007 / SC-NTF-007 — a failing receiver touches
// neither detection nor the email: each failure of §5 is logged once at warn, with
// channel "webhook" and its code; the cycle returns, the incident persists, and the spy
// mailer, configured beside the webhook, still receives its email. The bounds of §4
// hold: the send's limit, the 5000 ms connection timeout, and the body's 32 768 bytes.

let config: Config;
const listeners: WebhookListener[] = [];

beforeAll(() => {
  config = inject("ingestConfig");
});
afterAll(async () => {
  await Promise.all(listeners.map((l) => l.close()));
});

async function listener(...args: Parameters<typeof webhookListener>): Promise<WebhookListener> {
  const made = await webhookListener(...args);
  listeners.push(made);
  return made;
}

/**
 * One cycle over a new High incident, its webhook at `url` and the spy mailer beside it;
 * returns the webhook's logged code and the time from the sends' start to that line.
 */
async function failingRun(org: string, url: string, opts: CarrierOptions = {}) {
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  let started = 0;
  // The spy answers at once, so its send marks the moment the two sends start.
  const spy = spyNotify({
    onSend: async () => {
      started = Date.now();
    },
  });
  const { notify, logs } = await webhookCarrier(config, url, { ...opts, email: spy.notify.email });

  const result = await runDetectionCycle(detectConfig(config, org), notify);

  expect(result.alertsWritten).toBe(1);
  const incidents = await getIncidents(config, { agentId: agent });
  expect(incidents).toHaveLength(1);
  expect(spy.sent).toHaveLength(1);
  expect(logs).toHaveLength(1);
  expect(logs[0]?.msg).toBe("incident notification send failed");
  expect(logs[0]?.obj).toEqual({
    channel: "webhook",
    code: expect.any(String),
    incident_id: incidents[0]?.incident_id,
  });
  return { code: logs[0]?.obj.code, elapsed: (logs[0]?.at ?? 0) - started };
}

test("a 302 is EREDIRECT 302, and its Location is not followed", async () => {
  const second = await listener();
  const first = await listener({ status: 302, headers: { Location: second.url("/elsewhere") } });
  const { code } = await failingRun("notify-ac-007-redirect", first.url());
  expect(code).toBe("EREDIRECT 302");
  expect(first.posts).toHaveLength(1);
  expect(second.connections()).toBe(0);
  expect(second.posts).toHaveLength(0);
});

test("a 500 is EHTTP 500, and a 429 is EHTTP 429", async () => {
  const failing = await listener({ status: 500 });
  expect((await failingRun("notify-ac-007-500", failing.url())).code).toBe("EHTTP 500");
  const limited = await listener({ status: 429 });
  expect((await failingRun("notify-ac-007-429", limited.url())).code).toBe("EHTTP 429");
});

test("a receiver that never answers is cut at the send's limit, ESENDLIMIT, while the email delivers", async () => {
  const silent = await listener({ hang: true });
  const { code, elapsed } = await failingRun("notify-ac-007-limit", silent.url(), {
    sendLimitMs: 300,
  });
  expect(code).toBe("ESENDLIMIT");
  expect(silent.posts).toHaveLength(1);
  expect(elapsed).toBeGreaterThanOrEqual(250);
  expect(elapsed).toBeLessThan(300 + 1500);
});

test("a receiver silent for 10 000 ms after the connection is ETIMEDOUT, before the send's limit", async () => {
  const silent = await listener({ hang: true });
  const { code, elapsed } = await failingRun("notify-ac-007-silence", silent.url());
  expect(code).toBe("ETIMEDOUT");
  expect(silent.posts).toHaveLength(1);
  expect(elapsed).toBeGreaterThanOrEqual(9500);
  expect(elapsed).toBeLessThan(12_000);
});

test("a listener that never answers the TLS handshake is ETIMEDOUT, at the connection timeout", async () => {
  const tcp = await silentListener();
  try {
    const { code, elapsed } = await failingRun(
      "notify-ac-007-handshake",
      `https://127.0.0.1:${tcp.port}/hook`,
    );
    expect(code).toBe("ETIMEDOUT");
    expect(elapsed).toBeGreaterThanOrEqual(4500);
    expect(elapsed).toBeLessThan(5000 + 2000);
  } finally {
    await tcp.close();
  }
});

test("a TLS handshake never answered is cut at the send's limit, ESENDLIMIT, when that limit is the shorter", async () => {
  // Both bounds run from the start: the send's limit does not wait for the connection.
  const tcp = await silentListener();
  try {
    const { code, elapsed } = await failingRun(
      "notify-ac-007-handshake-limit",
      `https://127.0.0.1:${tcp.port}/hook`,
      { sendLimitMs: 300 },
    );
    expect(code).toBe("ESENDLIMIT");
    expect(elapsed).toBeGreaterThanOrEqual(250);
    expect(elapsed).toBeLessThan(300 + 1500);
  } finally {
    await tcp.close();
  }
});

test("a certificate the trusted roots did not issue fails with its verification's code", async () => {
  const pki = await relayPki();
  const untrusted = await listener({ cert: pki.relay });
  const { code } = await failingRun("notify-ac-007-certificate", untrusted.url());
  expect(code).toBe("UNABLE_TO_VERIFY_LEAF_SIGNATURE");
  expect(untrusted.posts).toHaveLength(0);
});

test("a closed port is ECONNREFUSED", async () => {
  const port = await closedPort();
  const { code } = await failingRun("notify-ac-007-closed", `https://127.0.0.1:${port}/hook`);
  expect(code).toBe("ECONNREFUSED");
});

test("the send refuses a body over 32 768 bytes before any connection: EBODYTOOLARGE", async () => {
  const target = await listener();
  const { notify } = await webhookCarrier(config, target.url());
  const send = notify.webhook?.sender;
  if (!send) throw new Error("no webhook part");
  const body = JSON.stringify({ text: "x".repeat(32_768) });
  const err = await send.post(body, 5000).then(
    () => null,
    (e: unknown) => e,
  );
  expect(sendFailureCode(err)).toBe("EBODYTOOLARGE");
  await new Promise((resolve) => setTimeout(resolve, 200));
  expect(target.connections()).toBe(0);
  // At the bound exactly, the body is sent.
  const atBound = `{"text":"${"x".repeat(32_768 - 11)}"}`;
  expect(Buffer.byteLength(atBound)).toBe(32_768);
  await expect(send.post(atBound, 5000)).resolves.toBeUndefined();
  expect(target.posts).toHaveLength(1);
  expect(target.connections()).toBe(1);
});
