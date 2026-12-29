import type { ClickHouseClient } from "@clickhouse/client";
import type pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { startDetectionDriver } from "../src/detect/driver.js";
import { loadRules, parseRule } from "../src/detect/engine.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { DetectStores } from "../src/detect/types.js";
import { enrollTestAgent, getAlerts, getIncidents, insertCgesRows } from "./helpers/db.js";
import { RULES_WINDOWS_DIR, detectConfig, spiedStores } from "./helpers/detect.js";
import { rawRule } from "./helpers/eval.js";
import { bothChannels } from "./helpers/silence.js";
import { type SoarHarness, getExecutions, shippedPlaybooks, soarHarness } from "./helpers/soar.js";
import { tablesHolding } from "./helpers/tables.js";

// cmdrule_ac_006 — SPEC-040 §Operational §1: with an alert of a line rule stored, grouped,
// notified and run through a playbook, neither the line nor a piece of it, a marked word, is in a
// table of Postgres nor in a log line; nor is it in the log of a pass that fails with the line in
// hand, when ClickHouse's answer cannot be parsed or Postgres refuses the alert. The passes are
// the production driver's (driver.ts), over the whole rule set and the line rule of this test.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
/** The marked word: lowercase, so that the folded line holds it as the line does. */
const MARK = `zqmark${RUN}`;
/** The word the rule looks for, which the rule holds and no store does. */
const WORD = `zqword${RUN}`;
const LINE = `probe.exe  "/${WORD}" ${MARK} --last`;
/** The control: a folder of the image's path, which the alert's matched attributes keep. */
const FOLDER = `folder-${RUN}`;

const LINE_RULE = parseRule(
  rawRule(
    { line: { "CommandLine|contains": ` -${WORD} ` }, condition: "line" },
    { id: "rule.line_probe", title: "A line rule of a test" },
  ),
);
const rules = [...loadRules(RULES_WINDOWS_DIR), LINE_RULE];

type LogLine = { event: string; fields: Record<string, unknown> };

let config: Config;
let harness: SoarHarness;

beforeAll(() => {
  config = inject("ingestConfig");
  harness = soarHarness(config, shippedPlaybooks());
});

afterAll(async () => {
  await harness?.close();
});

/** A Launch of `org`'s with the marked line, as the route writes it. */
async function launchWithTheLine(org: string): Promise<string> {
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await insertCgesRows(config, [
    {
      agent_id: agent,
      org_id: org,
      event_id: globalThis.crypto.randomUUID(),
      class_uid: 1007,
      activity_id: 1,
      process_pid: 7001,
      process_uid: `${agent}:7001:1`,
      process_name: "probe.exe",
      image_file_name: `C:\\Program Files\\${FOLDER}\\probe.exe`,
      process_command_line: LINE,
      process_kernel_record_unavailable: false,
      time: "2026-12-01 09:00:00.000000000",
    },
  ]);
  return agent;
}

/** Run the driver over `org` until its log or its alerts satisfy `done`; its log's lines. */
async function drive(
  org: string,
  done: (log: readonly LogLine[]) => boolean | Promise<boolean>,
  stores?: DetectStores,
  channels = bothChannels(),
): Promise<LogLine[]> {
  const log: LogLine[] = [];
  const record = (event: string, fields: Record<string, unknown> = {}) => {
    log.push({ event, fields });
  };
  const driver = startDetectionDriver({
    intervalMs: 50,
    listOrgs: async () => [org],
    runCycle: (id) =>
      runDetectionCycle(
        { ...detectConfig(config, id), rules, log: record, ...(stores ? { stores } : {}) },
        channels.notify,
        harness.soar,
      ),
    log: record,
  });
  try {
    const deadline = Date.now() + 20_000;
    while (!(await done(log))) {
      if (Date.now() > deadline) throw new Error("the driver did not reach the end in 20 s");
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  } finally {
    await driver.stop();
  }
  return log;
}

/** That no table and none of `texts` holds the marked word, nor the one the rule looks for. */
async function expectNowhere(...texts: unknown[]): Promise<void> {
  for (const word of [MARK, WORD]) {
    expect(await tablesHolding(config, word), "the tables that hold it").toEqual([]);
    for (const [i, text] of texts.entries()) {
      expect(JSON.stringify(text).toLowerCase().includes(word), `text ${i} holds it`).toBe(false);
    }
  }
}

test("cmdrule_ac_006: an alert of a line rule, its incident, notices, playbook and log hold nothing of the line", async () => {
  const org = `cmdrule-ac-006-${RUN}`;
  const agent = await launchWithTheLine(org);
  const channels = bothChannels();
  const log = await drive(
    org,
    async () => channels.posts.length > 0 && harness.logs.length > 0,
    undefined,
    channels,
  );

  const alerts = await getAlerts(config, { agentId: agent });
  expect(alerts.map((a) => a.rule_id)).toEqual([LINE_RULE.id]);
  const incidents = await getIncidents(config, { agentId: agent });
  expect(incidents).toHaveLength(1);
  expect(channels.emails.length).toBeGreaterThan(0);
  const incidentId = String(channels.posts[0]?.incident_id);
  expect(await getExecutions(config, incidentId)).toHaveLength(1);

  // The alert does keep what it always kept of the event, or the search would find nothing at all.
  expect(await tablesHolding(config, FOLDER)).toContain("ingest.alerts");
  await expectNowhere(alerts, incidents, channels.emails, channels.posts, harness.logs, log);
});

/** `client` with `method` replaced by what `make` gives for the one it had. */
function replacing<T extends object, K extends keyof T>(
  client: T,
  method: K,
  make: (own: T[K]) => unknown,
): T {
  return new Proxy(client, {
    get(target, prop) {
      const value = Reflect.get(target, prop, target);
      const own = typeof value === "function" ? value.bind(target) : value;
      return prop === method ? make(own) : own;
    },
  });
}

test("cmdrule_ac_006: a pass that fails over ClickHouse's answer, whose error quotes the line, logs nothing of it", async () => {
  const org = `cmdrule-ac-006-read-${RUN}`;
  await launchWithTheLine(org);
  const own = spiedStores(config);
  const thrown: string[] = [];
  // The forward read's answer, whole, in the error that its parsing throws.
  const ch = replacing(own.stores.ch, "query", (query) => async (params: { query: string }) => {
    const answer = await (query as ClickHouseClient["query"])(params);
    if (!params.query.includes("process_command_line")) return answer;
    return replacing(answer, "json", (json) => async () => {
      const rows = await (json as () => Promise<unknown>)();
      const error = new SyntaxError(`Unexpected token in JSON: ${JSON.stringify(rows)}`);
      thrown.push(error.message);
      throw error;
    });
  });
  try {
    const log = await drive(
      org,
      (lines) => lines.some((l) => l.event === "detect_driver_pass_error"),
      { pool: own.stores.pool, ch },
    );
    expect(thrown[0]).toContain(MARK);
    await expectNowhere(log);
  } finally {
    await own.close();
  }
});

test("cmdrule_ac_006: a pass that fails when Postgres refuses the alert logs nothing of the line, nor does the refusal quote it", async () => {
  const org = `cmdrule-ac-006-write-${RUN}`;
  await launchWithTheLine(org);
  const own = spiedStores(config);
  const refused: string[] = [];
  const pool = replacing(own.stores.pool, "query", (query) => (text: string, params: unknown) => {
    if (!text.includes("INSERT INTO alerts")) {
      return (query as (t: string, p: unknown) => Promise<unknown>)(text, params);
    }
    // As Postgres tells a row that breaks a constraint: with each of its values.
    const error = Object.assign(new Error("new row violates a constraint"), {
      code: "23514",
      detail: `Failing row contains (${JSON.stringify(params)}).`,
    });
    refused.push(error.detail);
    return Promise.reject(error);
  }) as pg.Pool;
  try {
    const log = await drive(
      org,
      (lines) => lines.some((l) => l.event === "detect_driver_pass_error"),
      { pool, ch: own.stores.ch },
    );
    // The line rule matched, and its alert's row was refused.
    expect(refused[0]).toContain(LINE_RULE.id);
    await expectNowhere(log, refused);
  } finally {
    await own.close();
  }
});
