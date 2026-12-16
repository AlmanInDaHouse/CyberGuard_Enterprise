import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { NotifyConfig } from "../src/notify/index.js";
import { buildNotifyConfig } from "../src/notify/transport.js";
import { enrollTestAgent, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";
import { type FakeSmtp, fakeSmtp } from "./helpers/smtp.js";
import {
  type SoarHarness,
  getExecutions,
  seedOfficeSpawn,
  shippedPlaybooks,
  soarHarness,
} from "./helpers/soar.js";
import { type LoopbackCert, loopbackCert, namedCert } from "./helpers/tls-cert.js";
import { resolveToLoopback, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// soar_ac_008 — SPEC-022 NFR-022-003: no record field and no log line holds an SMTP
// credential or the configured recipient's address. A failed send is reported by
// its code only, even when the server's error quotes the address. The mailer is
// the production one, configured with a password, against a local SMTP server that
// asks for it. With SPEC-022's Amendment 2026-12-15, no record field and no log line
// holds the webhook URL or any part of it either.

const RECIPIENT = "soc-team@cyberguard.test";
const PASSWORD = "s3cret-smtp-pass";

let config: Config;
let harness: SoarHarness;
beforeAll(() => {
  config = inject("ingestConfig");
  harness = soarHarness(config, shippedPlaybooks());
});
afterAll(async () => {
  await harness?.close();
});

type LogLine = { obj: Record<string, unknown>; msg: string };

/** The production notification carrier against `smtp`, its log captured. */
function realCarrier(
  smtp: FakeSmtp,
  cert: LoopbackCert,
): { notify: NotifyConfig; logs: LogLine[] } {
  const built = buildNotifyConfig(
    {
      ...config,
      INGEST_SMTP_HOST: "127.0.0.1",
      INGEST_SMTP_PORT: smtp.port,
      INGEST_SMTP_USER: "cg-notify",
      INGEST_SMTP_PASS: PASSWORD,
      INGEST_SMTP_FROM: "soc-noreply@cyberguard.test",
      INGEST_NOTIFY_RECIPIENT: RECIPIENT,
    },
    { tls: { ca: cert.cert } },
  );
  if (!built) throw new Error("notification not built");
  const logs: LogLine[] = [];
  return { notify: { ...built, log: { warn: (obj, msg) => logs.push({ obj, msg }) } }, logs };
}

async function runFor(org: string, notify: NotifyConfig) {
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  await runDetectionCycle(detectConfig(config, org), notify, harness.soar);
  const [incident] = await getIncidents(config, { agentId: agent });
  const [execution] = await getExecutions(config, incident?.incident_id ?? "");
  if (!execution) throw new Error("no execution");
  return execution;
}

function everything(...parts: unknown[]): string {
  return JSON.stringify(parts);
}

/** Whether the server received the password, in an AUTH PLAIN line, and only over TLS. */
function passwordSent(smtp: FakeSmtp): boolean {
  const isAuth = (c: string) => /^AUTH/i.test(c);
  // Every AUTH the server received came inside a TLS session.
  if (smtp.commands.filter(isAuth).length !== smtp.commandsOverTls.filter(isAuth).length) {
    return false;
  }
  return smtp.commandsOverTls.some((c) => {
    const payload = /^AUTH PLAIN (\S+)$/i.exec(c)?.[1];
    return (
      payload !== undefined && Buffer.from(payload, "base64").toString("utf8").includes(PASSWORD)
    );
  });
}

test("a successful run, with the password in use, records and logs neither it nor the address", async () => {
  const cert = await loopbackCert();
  const smtp = await fakeSmtp({ offerAuth: true, starttls: cert });
  try {
    const carrier = realCarrier(smtp, cert);
    const before = harness.logs.length;
    const execution = await runFor("soar-ac-008-ok", carrier.notify);

    expect(execution.status).toBe("completed");
    expect(execution.steps[1]).toMatchObject({ step_id: "notify", outcome: "done" });
    expect(passwordSent(smtp)).toBe(true);
    const seen = everything(execution, harness.logs.slice(before), carrier.logs);
    expect(seen).not.toContain(RECIPIENT);
    expect(seen).not.toContain(PASSWORD);
  } finally {
    await smtp.close();
  }
});

test("a send the server refuses, quoting the address, is recorded and logged by its code", async () => {
  const cert = await loopbackCert();
  const smtp = await fakeSmtp({
    offerAuth: true,
    starttls: cert,
    rcptReply: `550 5.1.1 <${RECIPIENT}>: user unknown`,
  });
  try {
    const carrier = realCarrier(smtp, cert);
    // The error the mailer gives here quotes the address.
    const email = carrier.notify.email;
    if (!email) throw new Error("no email part");
    const err = await email.mailer
      .sendMail({ from: email.from, to: RECIPIENT, subject: "s", text: "t" }, 5000)
      .then(
        () => null,
        (e: unknown) => e,
      );
    expect(String((err as Error | null)?.message)).toContain(RECIPIENT);

    const before = harness.logs.length;
    const execution = await runFor("soar-ac-008-refused", carrier.notify);

    expect(execution.status).toBe("failed");
    expect(execution.steps[1]).toMatchObject({
      step_id: "notify",
      outcome: "failed",
      detail: "send failed: EENVELOPE 550",
    });
    // SPEC-014's own failure log carries the code too, and its channel (SPEC-014
    // Amendment 2026-12-15 §5).
    expect(carrier.logs).toEqual([
      {
        obj: { channel: "email", code: "EENVELOPE 550", incident_id: expect.any(String) },
        msg: "incident notification send failed",
      },
    ]);
    expect(passwordSent(smtp)).toBe(true);
    const seen = everything(execution, harness.logs.slice(before), carrier.logs);
    expect(seen).not.toContain(RECIPIENT);
    expect(seen).not.toContain(PASSWORD);
  } finally {
    await smtp.close();
  }
});

test("a failed send whose error quotes the address and a secret is recorded and logged by its code", async () => {
  const rejected = Object.assign(
    new Error(
      `Can't send mail - all recipients were rejected: 550 5.1.1 <${RECIPIENT}>: user unknown; auth ${PASSWORD}`,
    ),
    { code: "EENVELOPE", responseCode: 550 },
  );
  const spy = spyNotify({ throwOnSend: rejected });
  const before = harness.logs.length;
  const execution = await runFor("soar-ac-008-failed", spy.notify);

  expect(execution.status).toBe("failed");
  expect(execution.steps[1]).toMatchObject({
    step_id: "notify",
    outcome: "failed",
    detail: "send failed: EENVELOPE 550",
  });
  expect(spy.logs).toEqual([
    {
      obj: { channel: "email", code: "EENVELOPE 550", incident_id: expect.any(String) },
      msg: "incident notification send failed",
    },
  ]);
  const seen = everything(execution, harness.logs.slice(before), spy.logs);
  expect(seen).not.toContain(RECIPIENT);
  expect(seen).not.toContain(PASSWORD);
});

test.each([
  [200, "completed", "done", "posted"],
  [500, "failed", "failed", "send failed: EHTTP 500"],
])(
  "a run whose webhook URL holds markers, its receiver answering %i, records and logs none of them",
  async (status, runStatus, outcome, detail) => {
    const domain = "cg-soar-webhook.test";
    const markers = ["hostmkr2s4d", "pathmkr6f8g", "querymkr1j3k"];
    const host = `${markers[0]}.${domain}`;
    const restore = resolveToLoopback(domain);
    const cert = await namedCert(host);
    const receiver = await webhookListener({ cert, status });
    try {
      const url = `https://${host}:${receiver.port}/hooks/${markers[1]}?token=${markers[2]}`;
      const spy = spyNotify();
      const carrier = await webhookCarrier(config, url, { ca: cert.cert, email: spy.notify.email });
      const before = harness.logs.length;
      const execution = await runFor(`soar-ac-008-webhook-${status}`, carrier.notify);

      expect(execution.status).toBe(runStatus);
      expect(execution.steps[2]).toMatchObject({ step_id: "notify_webhook", outcome, detail });
      // SPEC-014's post and the step's both reached the receiver.
      expect(receiver.bodies().map((b) => b.kind)).toEqual(["incident.created", "playbook.notify"]);
      const seen = everything(execution, harness.logs.slice(before), carrier.logs, spy.logs);
      for (const marker of markers) expect(seen).not.toContain(marker);
    } finally {
      restore();
      await receiver.close();
    }
  },
);
