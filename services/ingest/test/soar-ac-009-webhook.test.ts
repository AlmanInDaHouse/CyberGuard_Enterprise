import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { NotifyConfig } from "../src/notify/index.js";
import { PlaybookLoadError, loadPlaybooks } from "../src/soar/loader.js";
import { runPlaybooks } from "../src/soar/run.js";
import type { Playbook, SoarBounds } from "../src/soar/types.js";
import { enrollTestAgent, getAlerts, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";
import {
  type ExecutionRow,
  getExecutions,
  seedOfficeSpawn,
  shippedPlaybooks,
  soarHarness,
  testPlaybook,
} from "./helpers/soar.js";
import { type WebhookListener, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// soar_ac_009 — SPEC-022 Amendment 2026-12-15: the action notify.webhook. It loads with
// `title` and `text`, under the placeholders' policy; it posts SPEC-014's body, kind
// `playbook.notify`, to the deployment's INGEST_NOTIFY_WEBHOOK_URL, with the run's and
// the step's ids, the title and the text cut to 200 and 3000 code points; without the
// URL it is skipped; a failure, a cut and a dry run are recorded as notify.email's are.

const VALID = `id: pb_hook
version: 1
name: Webhook playbook
trust_sources: [rule]
trigger:
  on: incident.created
  when:
    severity_id_gte: 4
steps:
  - id: isolate
    action: agent.isolate
  - id: post
    action: notify.webhook
    mode: live
    params:
      title: "Pending: {{incident.title}}"
      text: "Incident {{incident.id}}\\n{{steps}}"
`;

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
  "playbook_id",
  "playbook_version",
  "execution_id",
  "step_id",
];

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

function dirWith(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "cg-pb-hook-"));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

test("a playbook with a notify.webhook step loads", () => {
  const [pb] = loadPlaybooks(dirWith({ "a.yml": VALID })).playbooks;
  expect(pb?.steps[1]).toEqual({
    id: "post",
    action: "notify.webhook",
    mode: "live",
    params: { title: "Pending: {{incident.title}}", text: "Incident {{incident.id}}\n{{steps}}" },
  });
});

test.each([
  [
    "{{steps}} in title",
    VALID.replace("Pending: {{incident.title}}", "Pending: {{steps}}"),
    /title holds a placeholder that is not allowed there: \{\{steps\}\}/,
  ],
  [
    "subject and body as its params",
    VALID.replace('title: "Pending', 'subject: "Pending').replace(
      'text: "Incident',
      'body: "Incident',
    ),
    /\/steps\/1/,
  ],
  [
    "an unknown placeholder in text",
    VALID.replace("Incident {{incident.id}}", "Incident {{incident.secret}}"),
    /text holds a placeholder that is not allowed there: \{\{incident\.secret\}\}/,
  ],
  ["no params", VALID.replace(/ {4}params:\n.*\n.*\n$/, ""), /\/steps\/1/],
  [
    "a url field in params",
    VALID.replace("    params:\n", "    params:\n      url: https://hooks.example.test/x\n"),
    /\/steps\/1/,
  ],
])("the loader refuses %s, naming the file", (_what, text, why) => {
  // The playbook without the one change loads, so the change is what the loader refuses:
  // a loader that refused every notify.webhook step would fail here.
  expect(loadPlaybooks(dirWith({ "good.yml": VALID })).playbooks).toHaveLength(1);
  const dir = dirWith({ "bad.yml": text });
  expect(() => loadPlaybooks(dir)).toThrow(PlaybookLoadError);
  expect(() => loadPlaybooks(dir)).toThrow(/^playbook bad\.yml: /);
  expect(() => loadPlaybooks(dir)).toThrow(why);
});

/** A new High incident of `org`, through one cycle with the given carriers. */
async function cycle(
  org: string,
  notify: NotifyConfig | undefined,
  playbooks: Playbook[],
  bounds?: Partial<SoarBounds>,
) {
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  const harness = soarHarness(config, playbooks, bounds);
  try {
    await runDetectionCycle(detectConfig(config, org), notify, harness.soar);
  } finally {
    await harness.close();
  }
  const [incident] = await getIncidents(config, { agentId: agent });
  if (!incident) throw new Error("no incident");
  const [execution] = await getExecutions(config, incident.incident_id);
  if (!execution) throw new Error("no execution");
  return { agent, incident, execution };
}

const outcomes = (execution: ExecutionRow) =>
  execution.steps.map((s) => [s.step_id, s.action, s.mode, s.outcome, s.detail]);

test("the shipped playbook posts its request after the email, and SPEC-014 posts its own", async () => {
  const target = await listener();
  const spy = spyNotify();
  const { notify, logs } = await webhookCarrier(config, target.url(), { email: spy.notify.email });
  const { agent, incident, execution } = await cycle(
    "soar-ac-009-shipped",
    notify,
    shippedPlaybooks(),
  );

  expect(execution.playbook_version).toBe(3);
  expect(execution.status).toBe("completed");
  expect(execution.steps.map((s) => [s.step_id, s.outcome])).toEqual([
    ["isolate", "would_do"],
    ["notify", "done"],
    ["notify_webhook", "done"],
  ]);
  expect(execution.steps[2]).toMatchObject({
    action: "notify.webhook",
    mode: "live",
    detail: "posted",
  });
  expect(spy.sent).toHaveLength(2);
  expect(logs).toEqual([]);

  const bodies = target.bodies();
  expect(bodies.map((b) => b.kind)).toEqual(["incident.created", "playbook.notify"]);
  const step = bodies[1] ?? {};
  expect(Object.keys(step)).toEqual(MEMBERS);
  const [alert] = await getAlerts(config, { agentId: agent });
  expect(step).toMatchObject({
    kind: "playbook.notify",
    incident_id: incident.incident_id,
    org_id: "soar-ac-009-shipped",
    title: incident.title,
    severity_id: 4,
    severity: "High",
    rule_ids: ["rule.office_spawns_script_host"],
    agent_id: agent,
    first_seen: alert?.event_time.toISOString(),
    playbook_id: "pb_high_severity_containment",
    playbook_version: 3,
    execution_id: execution.execution_id,
    step_id: "notify_webhook",
  });
  const text = String(step.text);
  expect(text.split("\n")[0]).toBe(`[CyberGuard] Containment pending: ${incident.title}`);
  expect(text).toContain(`isolate agent.isolate dry_run: would_do — would isolate agent ${agent}`);
  expect(text).toContain("notify notify.email live: done — sent");
});

test("without the URL, the step is skipped and the run completes", async () => {
  const target = await listener();
  const spy = spyNotify();
  const { execution } = await cycle("soar-ac-009-unset", spy.notify, shippedPlaybooks());
  expect(execution.status).toBe("completed");
  expect(execution.steps[2]).toMatchObject({
    step_id: "notify_webhook",
    outcome: "skipped",
    detail: "webhook is not configured",
  });
  expect(spy.sent).toHaveLength(2);
  expect(target.connections()).toBe(0);
});

test("with the webhook alone, the email step is skipped as unconfigured and the webhook step posts", async () => {
  const target = await listener();
  const { notify } = await webhookCarrier(config, target.url());
  const { execution } = await cycle("soar-ac-009-webhook-only", notify, shippedPlaybooks());
  expect(execution.status).toBe("completed");
  expect(execution.steps.map((s) => [s.step_id, s.outcome, s.detail])).toEqual([
    ["isolate", "would_do", expect.stringContaining("would isolate agent")],
    ["notify", "skipped", "notification is not configured"],
    ["notify_webhook", "done", "posted"],
  ]);
  expect(target.bodies().map((b) => b.kind)).toEqual(["incident.created", "playbook.notify"]);
});

test("a receiver answering 500 fails the step, and the run", async () => {
  const failing = await listener({ status: 500 });
  const spy = spyNotify();
  const { notify } = await webhookCarrier(config, failing.url(), { email: spy.notify.email });
  const { execution } = await cycle("soar-ac-009-500", notify, shippedPlaybooks());
  expect(execution.status).toBe("failed");
  expect(execution.steps[2]).toMatchObject({
    step_id: "notify_webhook",
    outcome: "failed",
    detail: "send failed: EHTTP 500",
  });
});

test("a receiver that never answers is cut at the step's bound", async () => {
  const silent = await listener({ hang: true });
  const spy = spyNotify();
  // SPEC-014's own post to the same receiver is cut at the carrier's shortened limit.
  const { notify } = await webhookCarrier(config, silent.url(), {
    email: spy.notify.email,
    sendLimitMs: 300,
  });
  const { execution } = await cycle("soar-ac-009-cut", notify, shippedPlaybooks(), {
    stepMs: 200,
    runMs: 5000,
  });
  expect(execution.status).toBe("failed");
  expect(outcomes(execution)).toEqual([
    [
      "isolate",
      "agent.isolate",
      "dry_run",
      "would_do",
      expect.stringContaining("would isolate agent"),
    ],
    ["notify", "notify.email", "live", "done", "sent"],
    ["notify_webhook", "notify.webhook", "live", "failed", "timed out after 200 ms"],
  ]);
});

/** A High incident created by a cycle with no carrier, for runPlaybooks called directly. */
async function bareIncident(org: string) {
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  await runDetectionCycle(detectConfig(config, org));
  const [incident] = await getIncidents(config, { agentId: agent });
  const [alert] = await getAlerts(config, { agentId: agent });
  if (!incident || !alert) throw new Error("no incident");
  return {
    incidentId: incident.incident_id,
    orgId: org,
    agentId: agent,
    title: incident.title,
    severityId: incident.severity_id,
    ruleId: alert.rule_id ?? "",
    eventTime: alert.event_time,
    detectionSource: "rule",
  };
}

test("a dry run is would_do, with the rendered title, and posts nothing", async () => {
  const target = await listener();
  const { notify } = await webhookCarrier(config, target.url());
  const created = await bareIncident("soar-ac-009-dry");
  const own = soarHarness(config, [
    testPlaybook({
      id: "pb_hook_dry",
      steps: [
        {
          id: "post",
          action: "notify.webhook",
          mode: "dry_run",
          params: { title: "Pending:\n{{incident.title}}", text: "{{steps}}" },
        },
      ],
    }),
  ]);
  try {
    await runPlaybooks(own.soar, notify, created);
  } finally {
    await own.close();
  }
  const [execution] = await getExecutions(config, created.incidentId);
  expect(execution?.status).toBe("completed");
  expect(execution?.steps[0]).toMatchObject({
    outcome: "would_do",
    detail: `would post: Pending: ${created.title}`,
  });
  expect(target.connections()).toBe(0);
});

test("a title over 200 code points and a text over 3000 arrive cut to 200 and 3000", async () => {
  const target = await listener();
  const { notify } = await webhookCarrier(config, target.url());
  const created = await bareIncident("soar-ac-009-cut-text");
  // Astral code points, two UTF-16 units each, so a cut by units would differ.
  const smile = String.fromCodePoint(0x1f600);
  const longTitle = smile.repeat(250);
  const longText = `${"é".repeat(1000)}${smile.repeat(2500)}`;
  const own = soarHarness(config, [
    testPlaybook({
      id: "pb_hook_long",
      steps: [
        {
          id: "post",
          action: "notify.webhook",
          mode: "live",
          params: { title: "{{incident.title}}", text: longText },
        },
      ],
    }),
  ]);
  try {
    await runPlaybooks(own.soar, notify, { ...created, title: longTitle });
  } finally {
    await own.close();
  }
  const [execution] = await getExecutions(config, created.incidentId);
  expect(execution?.steps[0]).toMatchObject({ outcome: "done", detail: "posted" });
  const [body] = target.bodies();
  const expected = `${smile.repeat(200)}\n${"é".repeat(1000)}${smile.repeat(2000)}`;
  expect(body?.text).toBe(expected);
  expect(Array.from(String(body?.text))).toHaveLength(200 + 1 + 3000);
});

test("a live title has its line breaks replaced with a space, as a subject's", async () => {
  const target = await listener();
  const { notify } = await webhookCarrier(config, target.url());
  const created = await bareIncident("soar-ac-009-live-title");
  const own = soarHarness(config, [
    testPlaybook({
      id: "pb_hook_live_title",
      steps: [
        {
          id: "post",
          action: "notify.webhook",
          mode: "live",
          params: { title: "Pending:\r\n{{incident.title}}\nnow", text: "Contain the host." },
        },
      ],
    }),
  ]);
  try {
    await runPlaybooks(own.soar, notify, created);
  } finally {
    await own.close();
  }
  const [execution] = await getExecutions(config, created.incidentId);
  expect(execution?.steps[0]).toMatchObject({ outcome: "done", detail: "posted" });
  const [body] = target.bodies();
  // The title is the text's first line alone; the LF after it is the step's own.
  expect(body?.text).toBe(`Pending: ${created.title} now\nContain the host.`);
});

// SPEC-022 Amendment 2026-12-15: the two cuts keep every body under SPEC-014's 32 768
// bytes, in each shape, so EBODYTOOLARGE cannot arise from a step. A control character
// takes six bytes in the body's JSON, the most a code point can take, and a title and a
// text past their cuts make the largest `text` a step can post.
test.each(["generic", "teams", "slack"] as const)(
  "in the %s shape, the largest text a step can post stays within the body's bound",
  async (format) => {
    const target = await listener();
    const { notify } = await webhookCarrier(config, target.url(), {
      extra: { INGEST_NOTIFY_WEBHOOK_FORMAT: format },
    });
    const created = await bareIncident(`soar-ac-009-worst-${format}`);
    const control = String.fromCharCode(1);
    const own = soarHarness(config, [
      testPlaybook({
        id: "pb_hook_worst",
        steps: [
          {
            id: "post",
            action: "notify.webhook",
            mode: "live",
            params: { title: control.repeat(300), text: control.repeat(6000) },
          },
        ],
      }),
    ]);
    try {
      await runPlaybooks(own.soar, notify, created);
    } finally {
      await own.close();
    }
    const [execution] = await getExecutions(config, created.incidentId);
    expect(execution?.steps[0]).toMatchObject({ outcome: "done", detail: "posted" });
    const [post] = target.posts;
    if (!post) throw new Error("no POST");
    const bytes = Buffer.byteLength(post.body);
    // More than the cut text's 3201 code points at six bytes each: the worst case was built.
    expect(bytes).toBeGreaterThan((200 + 1 + 3000) * 6);
    expect(bytes).toBeLessThanOrEqual(32_768);
  },
);
