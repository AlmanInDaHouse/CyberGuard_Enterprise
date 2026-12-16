import type { Config } from "../../src/config.js";
import { insertCgesEvent } from "./events-schema.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./read-schema.js";

/**
 * SPEC-010 Amendment 2026-12-15: drill_ac_004's incident, which drill_ac_006 and drill_ac_007
 * read too. Its alerts cite a process event (1007), a connection (4001) and a successful
 * logon (3002), the last two at the same `time`; each row's columns are those ingest writes
 * for its class (`services/ingest/src/routes/heartbeat.ts`), so a process column of a
 * connection or a logon holds its stored default, which the drill must not answer.
 */

/** Every member of the drill's row (SPEC-010 Amendment 2026-12-15, item 1). */
export const ROW_MEMBERS = [
  "class_uid",
  "event_id",
  "agent_id",
  "activity_id",
  "event_time",
  "process_pid",
  "process_uid",
  "process_name",
  "image_file_name",
  "process_parent_pid",
  "src_ip",
  "dst_ip",
  "net_protocol",
  "net_direction",
  "src_port",
  "dst_port",
  "user_uid",
  "status_code",
  "status_detail",
  "auth_protocol",
  "src_hostname",
  "user_name",
  "user_domain",
  "logon_type_id",
  "status_id",
  "auth_protocol_id",
  "elevated_token",
].sort();

/** The members each class fills, beside `class_uid`, `event_id`, `agent_id`, `activity_id`
 *  and `event_time`, which every class fills. */
export const CLASS_MEMBERS: Record<number, string[]> = {
  1007: ["process_pid", "process_uid", "process_name", "image_file_name", "process_parent_pid"],
  4001: [
    "process_pid",
    "process_uid",
    "src_ip",
    "dst_ip",
    "net_protocol",
    "net_direction",
    "src_port",
    "dst_port",
  ],
  3002: [
    "src_ip",
    "user_uid",
    "status_code",
    "status_detail",
    "auth_protocol",
    "src_hostname",
    "user_name",
    "user_domain",
    "logon_type_id",
    "status_id",
    "auth_protocol_id",
    "elevated_token",
  ],
};

export const COMMON_MEMBERS = ["class_uid", "event_id", "agent_id", "activity_id", "event_time"];

/** What a process row carries beside SPEC-010 §Data contracts §1's members: its `class_uid`
 *  and the members of classes 4001 and 3002, each `null` (Amendment 2026-12-15, item 1). */
export const PROCESS_ROW_EXTRAS = {
  class_uid: 1007,
  src_ip: null,
  dst_ip: null,
  net_protocol: null,
  net_direction: null,
  src_port: null,
  dst_port: null,
  user_uid: null,
  user_name: null,
  user_domain: null,
  status_code: null,
  status_detail: null,
  auth_protocol: null,
  src_hostname: null,
  logon_type_id: null,
  status_id: null,
  auth_protocol_id: null,
  elevated_token: null,
} as const;

export interface MixedIncident {
  orgId: string;
  agentId: string;
  incidentId: string;
  /** The rows in the drill's order, `(time, event_id)`, each with the value the drill must
   *  answer for each member of its class. */
  expected: Record<string, unknown>[];
  /** The logon's seeded user, which a viewer's answer must not hold. */
  userName: string;
  userDomain: string;
  userUid: string;
  logonEventId: string;
}

/** Seed the incident in `orgId`. Event ids are fixed per org, so that the two rows at the
 *  same `time` have a known `event_id` order (the connection's first). */
export async function seedMixedIncident(config: Config, orgId: string): Promise<MixedIncident> {
  const agentId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  const alertProcess = globalThis.crypto.randomUUID();
  const alertOthers = globalThis.crypto.randomUUID();
  const base = globalThis.crypto.randomUUID().slice(0, 35);
  const processId = `${base}1`;
  const connectionId = `${base}2`;
  const logonId = `${base}3`;
  const tied = "2026-12-15 08:00:02.000000000";

  await ensureAgent(config, agentId, orgId);
  // Inserted in the reverse of the drill's order: the order is the query's.
  await insertCgesEvent(config, {
    agentId,
    eventId: logonId,
    orgId,
    time: tied,
    classUid: 3002,
    activityId: 1,
    processPid: 0,
    processUid: "",
    processName: "",
    processParentPid: null,
    imageFileName: "",
    columns: {
      src_ip: "192.0.2.44",
      user_uid: "S-1-5-21-1004336348-1177238915-682003330-1104",
      user_name: "j.doe",
      user_domain: "CONTOSO",
      logon_type_id: 3,
      status_id: 1,
      status_code: "",
      status_detail: "",
      auth_protocol: "NTLM",
      auth_protocol_id: 1,
      src_hostname: "WS-0042",
      elevated_token: false,
    },
  });
  await insertCgesEvent(config, {
    agentId,
    eventId: connectionId,
    orgId,
    time: tied,
    classUid: 4001,
    activityId: 1,
    processPid: 5100,
    processUid: "",
    processName: "",
    processParentPid: null,
    imageFileName: "",
    columns: {
      src_ip: "10.0.0.5",
      src_port: 49733,
      dst_ip: "198.51.100.20",
      dst_port: 443,
      net_protocol: "tcp",
      net_direction: "outbound",
    },
  });
  await insertCgesEvent(config, {
    agentId,
    eventId: processId,
    orgId,
    time: "2026-12-15 08:00:00.000000000",
    classUid: 1007,
    activityId: 1,
    processPid: 5100,
    processUid: "{6f1d2c3b-0000-0000-0000-000000005100}",
    processName: "rundll32.exe",
    imageFileName: "C:\\Windows\\System32\\rundll32.exe",
    processParentPid: 900,
  });
  await insertAlertRow(config, {
    alertId: alertProcess,
    agentId,
    orgId,
    sourceEvents: [processId],
  });
  await insertAlertRow(config, {
    alertId: alertOthers,
    agentId,
    orgId,
    ruleId: "rule.v1det_test",
    sourceEvents: [connectionId, logonId],
  });
  await insertIncidentRow(config, {
    incidentId,
    agentId,
    orgId,
    alertIds: [alertProcess, alertOthers],
  });

  const common = (id: string, cls: number, time: string) => ({
    class_uid: cls,
    event_id: id,
    agent_id: agentId,
    activity_id: 1,
    event_time: time,
  });
  return {
    orgId,
    agentId,
    incidentId,
    userName: "j.doe",
    userDomain: "CONTOSO",
    userUid: "S-1-5-21-1004336348-1177238915-682003330-1104",
    logonEventId: logonId,
    expected: [
      {
        ...common(processId, 1007, "2026-12-15 08:00:00.000000000"),
        process_pid: 5100,
        process_uid: "{6f1d2c3b-0000-0000-0000-000000005100}",
        process_name: "rundll32.exe",
        image_file_name: "C:\\Windows\\System32\\rundll32.exe",
        process_parent_pid: 900,
      },
      {
        ...common(connectionId, 4001, tied),
        process_pid: 5100,
        process_uid: "",
        src_ip: "10.0.0.5",
        dst_ip: "198.51.100.20",
        net_protocol: "tcp",
        net_direction: "outbound",
        src_port: 49733,
        dst_port: 443,
      },
      {
        ...common(logonId, 3002, tied),
        src_ip: "192.0.2.44",
        user_uid: "S-1-5-21-1004336348-1177238915-682003330-1104",
        status_code: "",
        status_detail: "",
        auth_protocol: "NTLM",
        src_hostname: "WS-0042",
        user_name: "j.doe",
        user_domain: "CONTOSO",
        logon_type_id: 3,
        status_id: 1,
        auth_protocol_id: 1,
        elevated_token: false,
      },
    ],
  };
}

export interface FailedLogonIncident {
  orgId: string;
  incidentId: string;
  /** The row the drill must answer, each member of class 3002 as seeded. */
  expected: Record<string, unknown>;
}

/** An incident whose one alert cites one failed logon: its two codes, and its
 *  `elevated_token` stored `NULL`, as ingest writes a failure's (SPEC-020), which the drill
 *  answers as stored (SPEC-010 Amendment 2026-12-15, item 1) and the report prints with the
 *  codes (item 6). */
export async function seedFailedLogonIncident(
  config: Config,
  orgId: string,
): Promise<FailedLogonIncident> {
  const agentId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  const alertId = globalThis.crypto.randomUUID();
  const logonId = globalThis.crypto.randomUUID();
  const time = "2026-12-15 09:00:00.000000000";
  const columns = {
    src_ip: "192.0.2.45",
    user_uid: "S-1-5-21-1004336348-1177238915-682003330-1105",
    user_name: "a.smith",
    user_domain: "CONTOSO",
    logon_type_id: 3,
    status_id: 2,
    status_code: "0xC000006D",
    status_detail: "0xC000006A",
    auth_protocol: "NTLM",
    auth_protocol_id: 1,
    src_hostname: "WS-0043",
    elevated_token: null,
  };

  await ensureAgent(config, agentId, orgId);
  await insertCgesEvent(config, {
    agentId,
    eventId: logonId,
    orgId,
    time,
    classUid: 3002,
    activityId: 1,
    processPid: 0,
    processUid: "",
    processName: "",
    processParentPid: null,
    imageFileName: "",
    columns,
  });
  await insertAlertRow(config, {
    alertId,
    agentId,
    orgId,
    ruleId: "rule.v1det_test",
    sourceEvents: [logonId],
  });
  await insertIncidentRow(config, { incidentId, agentId, orgId, alertIds: [alertId] });
  return {
    orgId,
    incidentId,
    expected: {
      class_uid: 3002,
      event_id: logonId,
      agent_id: agentId,
      activity_id: 1,
      event_time: time,
      ...columns,
    },
  };
}

/** The row the drill must answer for `expected`: its class's members as given, every other
 *  member `null`. */
export function fullRow(expected: Record<string, unknown>): Record<string, unknown> {
  const row: Record<string, unknown> = {};
  for (const m of ROW_MEMBERS) row[m] = m in expected ? expected[m] : null;
  return row;
}
