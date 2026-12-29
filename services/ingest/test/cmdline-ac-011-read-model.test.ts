import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { parseRule } from "../src/detect/engine.js";
import { UnsupportedRuleError } from "../src/detect/errors.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { getCursor, readNewEvents } from "../src/detect/read-model.js";
import type { NormalizedEvent } from "../src/detect/types.js";
import {
  enrollTestAgent,
  getAlerts,
  insertCgesRows,
  insertLogonEvents,
  insertNetworkEvents,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { rawCategoryRule } from "./helpers/eval.js";
import { bothChannels } from "./helpers/silence.js";
import {
  POWERSHELL,
  type SoarHarness,
  WINWORD,
  getExecutions,
  shippedPlaybooks,
  soarHarness,
} from "./helpers/soar.js";
import { tablesHolding } from "./helpers/tables.js";

// cmdline_ac_011 — SPEC-021 §Data contracts §6: the forward read carries a process event's line,
// its user's SID and the three markers, on class 1007 alone; and a cycle that raises an alert
// from such an event, groups it, notifies and runs a playbook leaves neither text in Postgres.
// Since SPEC-040 a process_creation rule reads the line (cmdrule_ac_001 to 006); one that names
// the user, or the line in another category, is refused at load.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const TIME = "2026-12-01 09:00:0";

/** The five members a process event gains. */
const MEMBERS = [
  "commandLine",
  "processUserUid",
  "cmdLineRedacted",
  "cmdLinePossiblyTruncated",
  "kernelRecordUnavailable",
];

let config: Config;
let harness: SoarHarness;

beforeAll(() => {
  config = inject("ingestConfig");
  harness = soarHarness(config, shippedPlaybooks());
});

afterAll(async () => {
  await harness?.close();
});

/** A Launch of `org`'s, as the route writes it, with these columns. */
function launch(org: string, agent: string, pid: number, columns: Record<string, unknown> = {}) {
  return {
    agent_id: agent,
    org_id: org,
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: 1,
    process_pid: pid,
    process_uid: `${agent}:${pid}:1`,
    process_name: "powershell.exe",
    image_file_name: POWERSHELL,
    time: `${TIME}1.000000000`,
    ...columns,
  };
}

async function readAll(org: string): Promise<Map<string, NormalizedEvent>> {
  const cfg = detectConfig(config, org);
  const { events } = await readNewEvents(cfg, await getCursor(cfg), 1000);
  return new Map(events.map((e) => [e.eventId, e]));
}

/** The members of `event` that this SPEC adds, those it has. */
function added(event: NormalizedEvent | undefined): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(event ?? {}).filter(([member]) => MEMBERS.includes(member)),
  );
}

describe("cmdline_ac_011 — the read", () => {
  test("carries the five values on class 1007 alone, '' as null", async () => {
    const org = `cmdline-ac-011-${RUN}`;
    const agent = globalThis.crypto.randomUUID();
    const joined = launch(org, agent, 5001, {
      process_command_line: "powershell.exe -File report.ps1",
      process_user_uid: "S-1-5-21-1-2-3-1001",
      process_cmd_line_redacted: true,
      process_cmd_line_possibly_truncated: true,
      process_kernel_record_unavailable: false,
    });
    const known = launch(org, agent, 5002, { process_kernel_record_unavailable: false });
    const older = launch(org, agent, 5003);
    const connection = globalThis.crypto.randomUUID();
    const logon = globalThis.crypto.randomUUID();
    await insertCgesRows(config, [joined, known, older]);
    await insertNetworkEvents(config, [
      {
        agentId: agent,
        orgId: org,
        eventId: connection,
        processPid: 5001,
        srcIp: "192.0.2.10",
        srcPort: 49152,
        dstIp: "192.0.2.20",
        dstPort: 443,
        direction: "outbound",
        time: `${TIME}2.000000000`,
      },
    ]);
    await insertLogonEvents(config, [
      {
        agentId: agent,
        orgId: org,
        eventId: logon,
        userUid: "S-1-5-21-1-2-3-1001",
        userName: "alice",
        statusId: 1,
        logonTypeId: 2,
        time: `${TIME}3.000000000`,
      },
    ]);

    const events = await readAll(org);
    expect(events.size).toBe(5);
    expect(added(events.get(joined.event_id))).toEqual({
      commandLine: "powershell.exe -File report.ps1",
      processUserUid: "S-1-5-21-1-2-3-1001",
      cmdLineRedacted: true,
      cmdLinePossiblyTruncated: true,
      kernelRecordUnavailable: false,
    });
    expect(added(events.get(known.event_id))).toEqual({
      commandLine: null,
      processUserUid: null,
      cmdLineRedacted: false,
      cmdLinePossiblyTruncated: false,
      kernelRecordUnavailable: false,
    });
    expect(added(events.get(older.event_id))).toEqual({
      commandLine: null,
      processUserUid: null,
      cmdLineRedacted: false,
      cmdLinePossiblyTruncated: false,
      kernelRecordUnavailable: true,
    });
    expect(events.get(connection)?.classUid).toBe(4001);
    expect(added(events.get(connection))).toEqual({});
    expect(events.get(logon)?.classUid).toBe(3002);
    expect(added(events.get(logon))).toEqual({});
  });
});

describe("cmdline_ac_011 — no rule reads the user, nor the line outside process_creation", () => {
  const load = (category: string, key: string) => () =>
    parseRule(
      rawCategoryRule(category, { selection: { [key]: ["alpha"] }, condition: "selection" }),
    );

  test.each(["process_creation", "network_connection", "authentication"])(
    "a %s rule over the user is refused at load",
    (category) => {
      for (const key of ["User", "User|endswith"]) {
        expect(load(category, key)).toThrow(UnsupportedRuleError);
        expect(load(category, key)).toThrow(
          'field "User" in block "selection" is not in the rule vocabulary: no rule reads the user a process runs as (SPEC-040 §Out of scope)',
        );
      }
    },
  );

  test.each(["network_connection", "authentication"])(
    "a %s rule over the line is refused at load",
    (category) => {
      for (const key of ["CommandLine", "CommandLine|contains"]) {
        expect(load(category, key)).toThrow(UnsupportedRuleError);
        expect(load(category, key)).toThrow(
          `field "CommandLine" in block "selection" is a "process_creation" field, not a "${category}" one`,
        );
      }
    },
  );
});

describe("cmdline_ac_011 — nothing kept in Postgres holds them", () => {
  test("an alert, its incident, its notices and its playbook leave neither the line nor the SID", async () => {
    const org = `cmdline-ac-011-alert-${RUN}`;
    const agent = globalThis.crypto.randomUUID();
    const line = `line-${RUN}-probe`;
    const sid = `S-1-5-21-${Number.parseInt(RUN, 16)}-7719-1001`;
    // The control: a folder of the parent's path, which the alert's matched attributes keep.
    const folder = `folder-${RUN}`;
    const held = {
      process_command_line: `powershell.exe ${line}`,
      process_user_uid: sid,
      process_cmd_line_redacted: true,
      process_kernel_record_unavailable: false,
    };
    await enrollTestAgent(config, agent, org);
    await insertCgesRows(config, [
      launch(org, agent, 6001, {
        ...held,
        process_name: "winword.exe",
        image_file_name: WINWORD.replace("Office16", folder),
        time: `${TIME}0.000000000`,
      }),
      launch(org, agent, 6002, { ...held, process_parent_pid: 6001 }),
    ]);

    // The cycle does read both texts, or their absence below would say nothing.
    const events = [...(await readAll(org)).values()];
    expect(events.map((e) => added(e).commandLine)).toEqual([
      `powershell.exe ${line}`,
      `powershell.exe ${line}`,
    ]);
    const channels = bothChannels();
    const result = await runDetectionCycle(
      detectConfig(config, org),
      channels.notify,
      harness.soar,
    );
    expect(result.alertsWritten).toBe(1);

    const [alert] = await getAlerts(config, { agentId: agent });
    expect(alert?.rule_id).toBe("rule.office_spawns_script_host");
    expect(channels.emails.length).toBeGreaterThan(0);
    expect(channels.posts.length).toBeGreaterThan(0);
    const incidentId = String(channels.posts[0]?.incident_id);
    expect(await getExecutions(config, incidentId)).toHaveLength(1);

    expect(await tablesHolding(config, folder)).toContain("ingest.alerts");
    expect(await tablesHolding(config, line)).toEqual([]);
    expect(await tablesHolding(config, sid)).toEqual([]);
    for (const text of [channels.emails, channels.posts, harness.logs, alert]) {
      expect(JSON.stringify(text)).not.toContain(line);
      expect(JSON.stringify(text)).not.toContain(sid);
    }
  });
});
