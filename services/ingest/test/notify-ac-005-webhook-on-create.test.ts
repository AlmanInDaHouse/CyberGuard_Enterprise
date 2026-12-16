import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { enrollTestAgent, getAlerts, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";
import { seedOfficeSpawn } from "./helpers/soar.js";
import { type WebhookListener, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// SPEC-014 Amendment 2026-12-15 notify_ac_005 / SC-NTF-005 — with INGEST_NOTIFY_WEBHOOK_URL
// set, a created incident gives one POST to the URL, whose members are the incident's
// and the creating alert's, and a correlated update gives none; with the SMTP part
// configured too, the email and the POST start together, so a held email does not delay
// the POST. Through runDetectionCycle, against a local HTTPS listener.

let config: Config;
let listener: WebhookListener;

beforeAll(async () => {
  config = inject("ingestConfig");
  listener = await webhookListener();
});
afterAll(async () => {
  await listener?.close();
});

test("a created incident gives one POST with its members; a correlated alert gives none", async () => {
  const org = "notify-ac-005-create";
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  const { notify, logs } = await webhookCarrier(config, listener.url("/hook/create"));
  // The URL alone: a webhook part, no email part.
  expect(notify.webhook).toBeDefined();
  expect(notify.email).toBeUndefined();

  const before = listener.posts.length;
  await runDetectionCycle(detectConfig(config, org), notify);

  const [incident] = await getIncidents(config, { agentId: agent });
  const [alert] = await getAlerts(config, { agentId: agent });
  if (!incident || !alert) throw new Error("no incident");
  const posts = listener.bodies().slice(before);
  expect(posts).toHaveLength(1);
  expect(posts[0]).toMatchObject({
    kind: "incident.created",
    incident_id: incident.incident_id,
    org_id: org,
    title: incident.title,
    severity_id: incident.severity_id,
    rule_ids: [alert.rule_id],
    agent_id: agent,
    first_seen: alert.event_time.toISOString(),
  });
  expect(logs).toEqual([]);

  // A second alert that joins the incident: no POST.
  await seedOfficeSpawn(config, org, agent, 1);
  await runDetectionCycle(detectConfig(config, org), notify);
  expect(await getIncidents(config, { agentId: agent })).toHaveLength(1);
  expect(await getAlerts(config, { agentId: agent })).toHaveLength(2);
  expect(listener.posts.length - before).toBe(1);
});

test("with the email configured too, one email and one POST; a held email does not delay the POST", async () => {
  const org = "notify-ac-005-both";
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  let emailEnded = 0;
  const spy = spyNotify({
    delay: { ms: 2000 },
    onSend: async () => {
      emailEnded = Date.now();
    },
  });
  const { notify, logs } = await webhookCarrier(config, listener.url("/hook/both"), {
    email: spy.notify.email,
  });

  const before = listener.posts.length;
  await runDetectionCycle(detectConfig(config, org), notify);

  const [incident] = await getIncidents(config, { agentId: agent });
  const posts = listener.posts.slice(before);
  expect(spy.sent).toHaveLength(1);
  expect(spy.sent[0]?.text).toContain(incident?.incident_id ?? "MISSING");
  expect(posts).toHaveLength(1);
  expect(JSON.parse(posts[0]?.body ?? "{}").incident_id).toBe(incident?.incident_id);
  // The POST arrived while the email was still held.
  expect(emailEnded).toBeGreaterThan(0);
  expect(posts[0]?.at).toBeLessThan(emailEnded);
  expect(emailEnded - (posts[0]?.at ?? 0)).toBeGreaterThan(1000);
  expect(logs).toEqual([]);
});
