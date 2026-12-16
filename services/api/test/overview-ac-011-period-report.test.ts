import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { insertUserDirect } from "./helpers/db.js";
import { insertSuppressionRow } from "./helpers/detection.js";
import {
  getAs,
  seedAgent,
  seedAlert,
  seedExecution,
  seedIncident,
  seedRule,
  seedStatusChange,
  sessionOf,
  setRuleState,
  suitePool,
  unloadCatalog,
} from "./helpers/overview.js";
import { norm, pdfText, stripWs } from "./helpers/pdf.js";

// overview_ac_011 — SPEC-033 §Data contracts §7 and §8: the period report. The PDF, read with
// `unpdf`, holds each section of §7 with the figures `GET /v1/overview` answers for the same
// period and stores, the release version, and the note's text; with an incident assigned to a
// user, that user's email is nowhere in it. 501 high-severity incidents list 500 and "and 1
// more". One `report.period` row is written, with the session's user and org, the request's
// source address, and the dates and the SHA-256 of the bytes sent; when that row cannot be
// written, the answer is 503 and no PDF.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-011-${PREFIX}`;
const FROM = "2026-11-01";
const TO = "2026-11-03";
const PEER = "198.51.100.33";
const RULE = `rule.overview_011_${PREFIX}`;
const DISABLED_RULE = `rule.overview_011_off_${PREFIX}`;
const ASSIGNEE_EMAIL = `assignee-${PREFIX}@overview011.test`;
const REQUESTER_EMAIL = `requester-${PREFIX}@overview011.test`;
const HOST = `host-overview-011-${PREFIX}`;

const NOTE =
  "This report summarises the period as the stores held it when it was generated. It is not " +
  "evidence and carries no seal: an incident's evidence is its forensic export and report. A " +
  "status can change after generation. A technique listed under coverage means a rule names " +
  "it, not that every procedure of it is detected.";

interface Overview {
  generated_at: string;
  alerts: {
    total: number;
    suppressed: number;
    per_day: { day: string; count: number; suppressed: number }[];
    by_severity: { severity_id: number; count: number }[];
  };
  incidents: {
    opened: number;
    by_severity: { severity_id: number; count: number }[];
    by_status: { status: string; count: number }[];
    backlog: { status: string; count: number }[];
    time_to_acknowledge: Times;
    time_to_close: Times;
  };
  top_rules: { rule_id: string; title: string | null; alerts: number; suppressed: number }[];
  agents: {
    active: number;
    silent: number;
    stale_minutes: number;
    release_version: string | null;
    versions: { current: number; older: number; newer: number; unknown: number } | null;
  };
  playbooks: {
    started: number;
    completed: number;
    failed: number;
    running: number;
    stalled: number;
  };
}
interface Times {
  incidents: number;
  mean_seconds: number | null;
  median_seconds: number | null;
  pending: number;
  unrecorded: number;
}

const SEVERITY_NAMES = ["Unknown", "Informational", "Low", "Medium", "High", "Critical", "Fatal"];

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let refusing: FastifyInstance;
let requester: string;
let token: string;
/** The high-severity incidents, newest first. */
let highIds: string[] = [];
let overview: Overview;
let pdf: Buffer;
let text: string;

async function auditRows(userId: string) {
  const r = await pool.query<{
    user_id: string;
    org_id: string;
    action: string;
    target_id: string | null;
    outcome: string;
    source_ip: string | null;
    detail: Record<string, string>;
  }>(
    `SELECT user_id::text, org_id, action, target_id, outcome, host(source_ip) AS source_ip, detail
       FROM audit_log WHERE user_id = $1 ORDER BY id`,
    [userId],
  );
  return r.rows;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp({ ...services, releaseVersion: "1.2.3" });
  await app.ready();
  // A pool that fails the audit row alone: every read the report needs still answers.
  const refusingPool = new Proxy(services.pg, {
    get(target, prop, receiver) {
      if (prop !== "query") return Reflect.get(target, prop, receiver);
      return (text: unknown, ...rest: unknown[]) =>
        typeof text === "string" && text.trimStart().startsWith("INSERT INTO audit_log")
          ? Promise.reject(new Error("the audit row is refused"))
          : (target.query as (...a: unknown[]) => unknown).call(target, text, ...rest);
    },
  });
  refusing = buildApp({ ...services, pg: refusingPool, releaseVersion: "1.2.3" });
  await refusing.ready();

  requester = await insertUserDirect(config, {
    email: REQUESTER_EMAIL,
    role: "viewer",
    orgId: ORG,
  });
  token = await sessionOf(config, ORG, "viewer", requester);
  const assignee = await insertUserDirect(config, {
    email: ASSIGNEE_EMAIL,
    role: "analyst",
    orgId: ORG,
  });

  // Rules: one enabled with alerts in the period (more than 30 days ago), one disabled; the rules
  // other files of the suite loaded are no longer loaded, as after ingest's next start.
  await unloadCatalog(pool);
  await seedRule(pool, {
    ruleId: RULE,
    title: "Report rule",
    level: "high",
    tactics: ["execution", "persistence"],
    techniques: ["T1059.001"],
  });
  await seedRule(pool, {
    ruleId: DISABLED_RULE,
    title: "Report rule off",
    level: "low",
    tactics: ["discovery"],
    techniques: ["T1082"],
  });
  await setRuleState(pool, ORG, DISABLED_RULE, false);

  const agent = await seedAgent(pool, {
    orgId: ORG,
    lastSeen: "now()",
    agentVersion: "1.2.2",
    hostname: HOST,
  });
  await seedAgent(pool, { orgId: ORG, lastSeen: null, agentVersion: "1.2.3", hostname: HOST });

  const suppression = await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: RULE,
    createdAt: `${FROM}T10:00:00.000Z`,
    severityId: 4,
  });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: RULE,
    createdAt: `${FROM}T11:00:00.000Z`,
    severityId: 5,
  });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: RULE,
    createdAt: `${TO}T09:00:00.000Z`,
    suppressionId: suppression,
  });

  // An incident assigned to a user, acknowledged after 60 s and closed after 600 s.
  const assigned = await seedIncident(pool, {
    orgId: ORG,
    agentId: agent,
    createdAt: `${FROM}T12:00:00.000Z`,
    status: "resolved",
    severityId: 3,
    title: "Assigned incident",
    assignedTo: assignee,
  });
  await seedStatusChange(pool, ORG, assigned, "open", "acknowledged", `${FROM}T12:01:00.000Z`);
  await seedStatusChange(pool, ORG, assigned, "acknowledged", "resolved", `${FROM}T12:10:00.000Z`);

  // 501 high-severity incidents, a second apart on the second day.
  const r = await pool.query<{ incident_id: string; created_at: Date }>(
    `INSERT INTO ingest.incidents
       (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids,
        grouping_key, window_start, created_at)
     SELECT gen_random_uuid(), $1, $2, 'open', 'High ' || g, 4 + g % 3,
            '{"tactics":[],"techniques":[]}', ARRAY[gen_random_uuid()], $1 || '::high::' || g,
            t, t
       FROM generate_series(1, 501) AS g,
            LATERAL (SELECT '${FROM}T00:00:00Z'::timestamptz + interval '1 day'
                            + g * interval '1 second' AS t) AS s
     RETURNING incident_id, created_at`,
    [ORG, agent],
  );
  highIds = r.rows
    .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
    .map((row) => row.incident_id);

  // Executions: two of pb_report v1, one completed, one failed; one of pb_report v2 running.
  await seedExecution(pool, {
    orgId: ORG,
    incidentId: assigned,
    agentId: agent,
    playbookId: "pb_report",
    startedAt: `${FROM}T12:00:01.000Z`,
  });
  const second = highIds[0] as string;
  await seedExecution(pool, {
    orgId: ORG,
    incidentId: second,
    agentId: agent,
    playbookId: "pb_report",
    startedAt: `${FROM}T13:00:00.000Z`,
    status: "failed",
  });
  await seedExecution(pool, {
    orgId: ORG,
    incidentId: highIds[1] as string,
    agentId: agent,
    playbookId: "pb_report_two",
    playbookVersion: 2,
    startedAt: `${TO}T13:00:00.000Z`,
    status: "running",
  });

  const o = await getAs(app, token, `/v1/overview?from=${FROM}&to=${TO}`);
  expect(o.statusCode, o.body).toBe(200);
  overview = o.json() as Overview;

  const res = await getAs(app, token, `/v1/reports/period?from=${FROM}&to=${TO}`);
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["content-type"]).toBe("application/pdf");
  pdf = res.rawPayload;
  text = norm(await pdfText(pdf));
});
afterAll(async () => {
  await app?.close();
  await refusing?.close();
  await services?.close();
  await pool?.end();
});

const has = (line: string) => expect(text).toContain(norm(line));

describe("overview_ac_011 — the period report", () => {
  test("the header: the title, the period, the generation time, the release version and the note", () => {
    has("CyberGuard period report");
    has(`Period: ${FROM} to ${TO} (UTC), 3 days`);
    expect(text).toMatch(/generated: \d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}\.\d{3}z/);
    has("Release version: 1.2.3");
    has(NOTE);
  });

  test("the alerts: the totals, the table of days and the counts by severity, as the overview", () => {
    has("Alerts");
    has(
      `Alerts: ${overview.alerts.total} not suppressed, ${overview.alerts.suppressed} suppressed`,
    );
    expect(overview.alerts.total).toBe(2);
    for (const d of overview.alerts.per_day) {
      has(`${d.day}: ${d.count} alerts, ${d.suppressed} suppressed`);
    }
    for (const s of overview.alerts.by_severity) {
      has(`Alerts of severity ${s.severity_id} (${SEVERITY_NAMES[s.severity_id]}): ${s.count}`);
    }
  });

  test("the incidents: opened, by severity, by status, the backlog and the two times", () => {
    has(`Incidents opened: ${overview.incidents.opened}`);
    expect(overview.incidents.opened).toBe(502);
    for (const s of overview.incidents.by_severity) {
      has(`Incidents of severity ${s.severity_id} (${SEVERITY_NAMES[s.severity_id]}): ${s.count}`);
    }
    for (const s of overview.incidents.by_status) has(`Incidents ${s.status}: ${s.count}`);
    for (const s of overview.incidents.backlog) has(`Backlog ${s.status}: ${s.count}`);
    const times = (label: string, t: Times) =>
      `${label}: ${t.incidents} incidents, mean ${t.mean_seconds === null ? "none" : `${t.mean_seconds} s`}, median ${t.median_seconds === null ? "none" : `${t.median_seconds} s`}, pending ${t.pending}, unrecorded ${t.unrecorded}`;
    expect(overview.incidents.time_to_acknowledge).toMatchObject({
      incidents: 1,
      mean_seconds: 60,
    });
    has(times("Time to acknowledge", overview.incidents.time_to_acknowledge));
    has(times("Time to close", overview.incidents.time_to_close));
  });

  test("the top rules, with their titles", () => {
    expect(overview.top_rules.map((r) => r.rule_id)).toContain(RULE);
    for (const r of overview.top_rules) {
      has(
        `${r.rule_id}: ${r.title ?? "not in the catalog"}, ${r.alerts} alerts, ${r.suppressed} suppressed`,
      );
    }
  });

  test("the high-severity incidents: 500 of 501, newest first, then and 1 more", () => {
    has("High-severity incidents");
    const flat = stripWs(text);
    for (const id of highIds.slice(0, 500)) expect(flat).toContain(id);
    expect(flat).not.toContain(highIds[500]);
    // Newest first: the first listed comes before the second.
    expect(flat.indexOf(highIds[0] as string)).toBeLessThan(flat.indexOf(highIds[1] as string));
    has("and 1 more");
    has("High 501");
    // The incident of severity 3 is not among them.
    expect(text).not.toContain("assigned incident");
  });

  test("the coverage: the loaded rules by tactic, with level, techniques, state and alerts in the period", () => {
    has("Coverage");
    has(`${RULE} (high): T1059.001, enabled, 2 alerts, 1 suppressed in the period`);
    has(`${DISABLED_RULE} (low): T1082, disabled, 0 alerts, 0 suppressed in the period`);
    // Under each of the rule's tactics.
    const flat = stripWs(text);
    const at = (s: string) => flat.indexOf(stripWs(norm(s)));
    expect(at("execution:")).toBeGreaterThan(-1);
    expect(at("persistence:")).toBeGreaterThan(at("execution:"));
    has("reconnaissance: no loaded rule");
  });

  test("the agents, as they stand when the report is generated", () => {
    expect(overview.agents).toMatchObject({ active: 2, silent: 1, release_version: "1.2.3" });
    has(`Active agents: ${overview.agents.active}`);
    has(
      `Silent agents: ${overview.agents.silent} (no heartbeat for ${overview.agents.stale_minutes} minutes)`,
    );
    has("Versions against 1.2.3: current 1, older 1, newer 0, unknown 0");
  });

  test("the playbook executions, by playbook id and version and by status, with the stalled ones", () => {
    const p = overview.playbooks;
    has(
      `Executions started: ${p.started}, completed ${p.completed}, failed ${p.failed}, running ${p.running}, stalled ${p.stalled}`,
    );
    expect(p).toEqual({ started: 3, completed: 1, failed: 1, running: 1, stalled: 1 });
    has("pb_report v1: started 2, completed 1, failed 1, running 0, stalled 0");
    has("pb_report_two v2: started 1, completed 0, failed 0, running 1, stalled 1");
  });

  test("the PDF names no person: neither the assignee's nor the requester's email, nor a host name", () => {
    expect(text).not.toContain(ASSIGNEE_EMAIL.toLowerCase());
    expect(text).not.toContain(REQUESTER_EMAIL.toLowerCase());
    expect(text).not.toContain(HOST.toLowerCase());
    expect(text).not.toContain("@");
  });

  test("one report.period row, with the session's user and org, the source address, the dates and the SHA-256 of the bytes sent", async () => {
    expect(await auditRows(requester)).toEqual([
      {
        user_id: requester,
        org_id: ORG,
        action: "report.period",
        target_id: null,
        outcome: "ok",
        source_ip: PEER,
        detail: {
          from: FROM,
          to: TO,
          report_sha256: createHash("sha256").update(pdf).digest("hex"),
        },
      },
    ]);
  });

  test("when the row cannot be written, the answer is 503 and no PDF", async () => {
    const userId = globalThis.crypto.randomUUID();
    const other = await sessionOf(config, ORG, "admin", userId);
    const res = await getAs(refusing, other, `/v1/reports/period?from=${FROM}&to=${TO}`);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(res.headers["content-type"]).not.toContain("application/pdf");
    expect(await auditRows(userId)).toEqual([]);
  });

  test("without a release version, the header reads unknown", async () => {
    const bare = buildApp({ ...services, releaseVersion: null });
    await bare.ready();
    try {
      const res = await getAs(bare, token, `/v1/reports/period?from=${TO}&to=${TO}`);
      expect(res.statusCode).toBe(200);
      expect(norm(await pdfText(res.rawPayload))).toContain("release version: unknown");
    } finally {
      await bare.close();
    }
  });
});
