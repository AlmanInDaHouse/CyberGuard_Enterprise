import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, inject, test } from "vitest";
import { type Out, reportAlerts } from "../bench/measure/alerts-report.js";
import { enrollTestAgent, insertCgesRows } from "./helpers/db.js";
import { RULES_WINDOWS_DIR } from "./helpers/detect.js";

// The report of the elevated measurement of SPEC-040 §Operational §4 (bench/measure/
// measure-alerts.test.ts), over stored events: it counts what the rules raise and holds nothing
// of an event. The capture before it needs the real agent, elevated.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const MARK = `zqmark${RUN}`;

/** The line of a positive case of the fixture of the rule over a computer's administrative share. */
function matchingCase(): { Image: string; CommandLine: string } {
  const file = join(RULES_WINDOWS_DIR, "..", "tests", "admin_share_used.test.json");
  const { cases } = JSON.parse(readFileSync(file, "utf8")) as {
    cases: { event: { Image: string; CommandLine: string }; expected_match: boolean }[];
  };
  const found = cases.find((c) => c.expected_match && c.event.Image.startsWith("C:\\Windows\\"));
  if (found === undefined) throw new Error("the fixture has no such case");
  return found.event;
}

test("measure_alerts: the report counts the alerts of each rule and holds nothing of an event", async () => {
  const config = inject("ingestConfig");
  const org = `org-measure-${RUN}`;
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  const matching = matchingCase();
  const start = (i: number, over: Record<string, unknown>) => ({
    agent_id: agent,
    org_id: org,
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: 1,
    process_pid: 7100 + i,
    process_uid: `${agent}:${7100 + i}:1`,
    process_name: `${MARK}.exe`,
    image_file_name: `C:\\Program Files\\${MARK}\\${MARK}.exe`,
    process_command_line: `${MARK}.exe --started ${i}`,
    process_kernel_record_unavailable: false,
    time: `2026-12-01 09:0${i}:00.000000000`,
    ...over,
  });
  await insertCgesRows(config, [
    start(0, {}),
    start(1, { process_command_line: "", process_kernel_record_unavailable: true }),
    start(2, { process_cmd_line_redacted: true }),
    start(3, {
      image_file_name: matching.Image,
      process_command_line: `${matching.CommandLine} ${MARK}`,
    }),
  ]);

  const told: { event: string; fields: Record<string, unknown> }[] = [];
  const out: Out = (event, fields) => told.push({ event, fields });
  const read = await reportAlerts(config, org, agent, 60, out);

  expect(read).toEqual({ stored: 4, evaluated: 4 });
  const of = (event: string) => told.filter((t) => t.event === event).map((t) => t.fields);
  expect(of("measure_alerts_events")).toEqual([
    { minutes: 60, events: 4, starts: 4, connections: 0, logons: 0 },
  ]);
  expect(of("measure_alerts_lines")).toEqual([
    { different_lines: 3, not_known: 1, empty: 0, hidden_in_part: 1, cut: 0 },
  ]);
  expect(of("measure_alerts_rule")).toEqual([
    { rule: "rule.admin_share_used", reads_the_line: true, alerts: 1, alerts_a_day: 24 },
  ]);
  expect(of("measure_alerts_done")).toEqual([
    expect.objectContaining({ events_evaluated: 4, rules_that_fired: 1, alerts: 1, incidents: 1 }),
  ]);
  expect(JSON.stringify(told)).not.toContain(MARK);
});
