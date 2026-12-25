import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { type Config, ConfigError, loadConfig, loadConfigFor } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { webhookBody, webhookPayload } from "../src/notify/webhook.js";
import { enrollTestAgent, getAlerts, getIncidents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";
import { getExecutions, seedOfficeSpawn, shippedPlaybooks, soarHarness } from "./helpers/soar.js";
import { type WebhookListener, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// SPEC-014 Amendment 2026-12-15 notify_ac_010 / SC-NTF-009 — the two fixed shapes of §3,
// chosen by INGEST_NOTIFY_WEBHOOK_FORMAT (approved by Manuel on 2026-12-16): `teams`, the
// Adaptive Card a Teams Workflows webhook reads, and `slack`, one `text` member, each
// carrying the generic body's values and no other; `generic` by default.

const VARIABLE = "INGEST_NOTIFY_WEBHOOK_FORMAT";
/** The generic body's members that become facts: all but `text` and `kind`, in order. */
const FACTS = [
  "incident_id",
  "org_id",
  "title",
  "severity_id",
  "severity",
  "rule_ids",
  "agent_id",
  "first_seen",
];

let config: Config;
let listener: WebhookListener;

beforeAll(async () => {
  config = inject("ingestConfig");
  listener = await webhookListener();
});
afterAll(async () => {
  await listener?.close();
});

test("the configuration refuses another format with its reason, and reads an empty one as generic", () => {
  for (const value of ["markdown", "Teams", " slack", "generic,teams"]) {
    expect(() => loadConfigFor([VARIABLE], { [VARIABLE]: value })).toThrow(
      new ConfigError(VARIABLE, "must be one of generic, teams, slack"),
    );
  }
  for (const value of ["generic", "teams", "slack"] as const) {
    expect(loadConfigFor([VARIABLE], { [VARIABLE]: value })[VARIABLE]).toBe(value);
  }
  expect(loadConfigFor([VARIABLE], { [VARIABLE]: "" })[VARIABLE]).toBe("generic");
  expect(loadConfigFor([VARIABLE], {})[VARIABLE]).toBe("generic");
  const env = {
    INGEST_PG_URL: config.INGEST_PG_URL,
    INGEST_CH_URL: config.INGEST_CH_URL,
    INGEST_REDIS_URL: config.INGEST_REDIS_URL,
    INGEST_CA_PASSPHRASE: config.INGEST_CA_PASSPHRASE,
  };
  expect(loadConfig({ ...env, [VARIABLE]: "" })[VARIABLE]).toBe("generic");
});

/** One cycle over a new High incident, posting in `format`; the bodies and the facts' values. */
async function postedIn(format: "teams" | "slack", org: string, withPlaybook = false) {
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await seedOfficeSpawn(config, org, agent);
  const spy = spyNotify();
  const { notify, logs } = await webhookCarrier(config, listener.url(`/hook/${org}`), {
    email: spy.notify.email,
    extra: { [VARIABLE]: format },
  });
  const harness = withPlaybook ? soarHarness(config, shippedPlaybooks()) : undefined;
  const before = listener.posts.length;
  try {
    await runDetectionCycle(detectConfig(config, org), notify, harness?.soar);
  } finally {
    await harness?.close();
  }
  expect(logs).toEqual([]);
  const [incident] = await getIncidents(config, { agentId: agent });
  const [alert] = await getAlerts(config, { agentId: agent });
  if (!incident || !alert) throw new Error("no incident");
  const values: Record<string, string> = {
    incident_id: incident.incident_id,
    org_id: org,
    title: incident.title,
    severity_id: "4",
    severity: "High",
    rule_ids: "rule.office_spawns_script_host",
    agent_id: agent,
    first_seen: alert.event_time.toISOString(),
  };
  const text = `[CyberGuard] New incident ${incident.incident_id}, severity High (4): ${incident.title}`;
  const execution = withPlaybook
    ? (await getExecutions(config, incident.incident_id))[0]
    : undefined;
  return { bodies: listener.bodies().slice(before), values, text, incident, execution };
}

test("teams: the Adaptive Card, its TextBlock the generic text, its FactSet one fact per member", async () => {
  const { bodies, values, text } = await postedIn("teams", "notify-ac-010-teams");
  expect(bodies).toEqual([
    {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          contentUrl: null,
          content: {
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            type: "AdaptiveCard",
            version: "1.2",
            body: [
              { type: "TextBlock", text, weight: "Bolder", wrap: true },
              { type: "FactSet", facts: FACTS.map((title) => ({ title, value: values[title] })) },
            ],
          },
        },
      ],
    },
  ]);
});

test("slack: one text member, the generic text then a line per fact", async () => {
  const { bodies, values, text } = await postedIn("slack", "notify-ac-010-slack");
  expect(bodies).toEqual([
    { text: [text, ...FACTS.map((name) => `${name}: ${values[name]}`)].join("\n") },
  ]);
});

test("teams: SPEC-022's step, whose text has more lines, gets a second TextBlock and its ids as facts", async () => {
  const { bodies, incident, execution } = await postedIn("teams", "notify-ac-010-step", true);
  expect(execution?.steps.map((s) => [s.step_id, s.outcome])).toEqual([
    ["isolate", "would_do"],
    ["notify", "done"],
    ["notify_webhook", "done"],
  ]);
  const card = (bodies[1] as { attachments: { content: { body: unknown[] } }[] }).attachments[0]
    ?.content.body as Record<string, unknown>[];
  expect(card).toHaveLength(3);
  expect(card[0]).toEqual({
    type: "TextBlock",
    text: `[CyberGuard] Containment pending: ${incident.title}`,
    weight: "Bolder",
    wrap: true,
  });
  expect(card[1]).toMatchObject({ type: "TextBlock", wrap: true });
  expect(card[1]?.weight).toBeUndefined();
  expect(String(card[1]?.text)).toContain("isolate agent.isolate dry_run: would_do");
  const facts = (card[2] as { facts: { title: string; value: string }[] }).facts;
  expect(facts.map((f) => f.title)).toEqual([
    ...FACTS,
    "playbook_id",
    "playbook_version",
    "execution_id",
    "step_id",
  ]);
  expect(facts.slice(-4).map((f) => f.value)).toEqual([
    "pb_high_severity_containment",
    "3",
    execution?.execution_id,
    "notify_webhook",
  ]);
});

test("slack: &, < and > in the text are written &amp;, &lt; and &gt;", () => {
  const title = "a & b <c> d";
  const body = webhookBody(`[CyberGuard] ${title}`, "incident.created", {
    incidentId: "0193b3c0-0000-7000-8000-000000001001",
    orgId: "notify-ac-010",
    title,
    severityId: 4,
    ruleId: "rule.test",
    agentId: "0193b3c0-0000-7000-8000-0000000010aa",
    eventTime: new Date("2026-12-15T10:00:00.000Z"),
  });
  const slack = JSON.parse(webhookPayload(body, "slack")) as Record<string, unknown>;
  expect(Object.keys(slack)).toEqual(["text"]);
  const text = String(slack.text);
  expect(text.split("\n")[0]).toBe("[CyberGuard] a &amp; b &lt;c&gt; d");
  expect(text).toContain("title: a &amp; b &lt;c&gt; d");
  expect(text).not.toMatch(/[<>]|&(?!amp;|lt;|gt;)/);
  // The generic and teams shapes carry the title as it is.
  expect(JSON.parse(webhookPayload(body, "generic")).title).toBe(title);
});
