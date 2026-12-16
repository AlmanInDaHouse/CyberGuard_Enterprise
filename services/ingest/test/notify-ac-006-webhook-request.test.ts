import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { notifyIncidentCreated } from "../src/notify/index.js";
import { enrollTestAgent, getAlerts, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { seedOfficeSpawn } from "./helpers/soar.js";
import { type WebhookListener, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// SPEC-014 Amendment 2026-12-15 notify_ac_006 / SC-NTF-006 — the request a receiver
// reads: a POST to the URL's path and query, with the three headers §4 names beside
// those Node's client writes itself, no cookie and no authorization, and, with no
// format set, the generic body of §3, member for member.

const TARGET = "/services/T0001/B0002/abcDEF?team=soc&channel=alerts";
const MEMBERS = [
  "text",
  "kind",
  "incident_id",
  "org_id",
  "title",
  "severity_id",
  "severity",
  "rule_ids",
  "agent_id",
  "first_seen",
];
const CAPTIONS = ["Unknown", "Informational", "Low", "Medium", "High", "Critical", "Fatal"];

let config: Config;
let listener: WebhookListener;

beforeAll(async () => {
  config = inject("ingestConfig");
  listener = await webhookListener();
});
afterAll(async () => {
  await listener?.close();
});

test("a POST to the URL's path and query, with its headers and the generic body", async () => {
  const org = "notify-ac-006-request";
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  const { notify } = await webhookCarrier(config, listener.url(TARGET));

  const before = listener.posts.length;
  await runDetectionCycle(detectConfig(config, org), notify);

  const [incident] = await getIncidents(config, { agentId: agent });
  const [alert] = await getAlerts(config, { agentId: agent });
  if (!incident || !alert) throw new Error("no incident");
  const [post] = listener.posts.slice(before);
  if (!post) throw new Error("no POST");
  expect(post.method).toBe("POST");
  expect(post.target).toBe(TARGET);
  expect(post.headers["content-type"]).toBe("application/json; charset=utf-8");
  expect(post.headers["user-agent"]).toBe("CyberGuard");
  expect(post.headers.cookie).toBeUndefined();
  expect(post.headers.authorization).toBeUndefined();
  // Node's client writes Host and Connection; the send adds three, and no other.
  expect([...post.headerNames].sort()).toEqual([
    "connection",
    "content-length",
    "content-type",
    "host",
    "user-agent",
  ]);
  expect(Number(post.headers["content-length"])).toBe(Buffer.byteLength(post.body));

  const body = JSON.parse(post.body) as Record<string, unknown>;
  expect(Object.keys(body)).toEqual(MEMBERS);
  expect(body).toEqual({
    text: `[CyberGuard] New incident ${incident.incident_id}, severity High (4): ${incident.title}`,
    kind: "incident.created",
    incident_id: incident.incident_id,
    org_id: org,
    title: incident.title,
    severity_id: 4,
    severity: "High",
    rule_ids: ["rule.office_spawns_script_host"],
    agent_id: agent,
    first_seen: alert.event_time.toISOString(),
  });
  expect(body.first_seen).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
});

test("severity is OCSF's caption of severity_id, for each of 0 to 6", async () => {
  const { notify } = await webhookCarrier(config, listener.url("/hook/severity"));
  const before = listener.posts.length;
  for (let severityId = 0; severityId <= 6; severityId += 1) {
    await notifyIncidentCreated(notify, {
      incidentId: `0193b3c0-0000-7000-8000-00000000000${severityId}`,
      orgId: "notify-ac-006-severity",
      title: "execution activity on agent",
      severityId,
      ruleId: "rule.test",
      agentId: "0193b3c0-0000-7000-8000-0000000000aa",
      eventTime: new Date("2026-12-15T10:00:00.123Z"),
    });
  }
  const bodies = listener.bodies().slice(before);
  expect(bodies.map((b) => [b.severity_id, b.severity])).toEqual(
    CAPTIONS.map((caption, id) => [id, caption]),
  );
  expect(bodies.map((b) => b.text)).toEqual(
    CAPTIONS.map(
      (caption, id) =>
        `[CyberGuard] New incident 0193b3c0-0000-7000-8000-00000000000${id}, severity ${caption} (${id}): execution activity on agent`,
    ),
  );
  expect(new Set(bodies.map((b) => b.first_seen))).toEqual(new Set(["2026-12-15T10:00:00.123Z"]));
});
