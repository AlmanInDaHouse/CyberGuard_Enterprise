import { expect } from "vitest";
import type { Config } from "../../src/config.js";
import { issueToken } from "./db.js";
import type { LogLine, RenewHarness } from "./renew.js";
import { heartbeat } from "./response.js";
import { type AgentIdentity, enroll } from "./test-client.js";
import { withChClient } from "./throwaway.js";

// SPEC-042 — what an agent of Windows sends, one element of each shape the wire takes; what one of
// Linux sends, a logon by SSH and a use of sudo; and what the store holds of an agent. The addresses
// are of the documentation ranges and the accounts are made up.

/** An `events[]` element. */
export type WireEvent = Record<string, unknown> & { event_id: string; class_uid: number };

/** What each element holds that no line of the log may repeat. */
export const EVENT_TEXTS = [
  "platform-probe",
  "platform.person",
  "S-1-5-21-1-2-3-1042",
  "PLATFORM-WS",
  "192.0.2.42",
  "198.51.100.42",
  "platform.linux",
  "platform.target",
] as const;

/** A process, a connection, a logon that succeeded and one that failed, a minute old. */
export function wireEvents(): WireEvent[] {
  const time = String(BigInt(Date.now() - 60_000) * 1_000_000n);
  const logon = {
    class_uid: 3002,
    category_uid: 3,
    activity_id: 1,
    time,
    user: { uid: "S-1-5-21-1-2-3-1042", name: "platform.person", domain: "PLATFORM-WS" },
    logon_type_id: 3,
    auth_protocol: "NTLM",
    auth_protocol_id: 1,
    src_endpoint: { ip: "192.0.2.42", hostname: "PLATFORM-WS" },
  };
  return [
    {
      event_id: globalThis.crypto.randomUUID(),
      class_uid: 1007,
      activity_id: 1,
      time,
      process: {
        pid: 4242,
        uid: "platform-probe:4242",
        name: "platform-probe.exe",
        created_time: time,
        parent_pid: 4,
        command_line: "platform-probe.exe --seen",
        image_file_name: "C:\\Probe\\platform-probe.exe",
      },
    },
    {
      event_id: globalThis.crypto.randomUUID(),
      class_uid: 4001,
      activity_id: 1,
      time,
      src_endpoint: { ip: "192.0.2.42", port: 50_042 },
      dst_endpoint: { ip: "198.51.100.42", port: 443 },
      connection_info: { protocol_name: "tcp", direction: "outbound" },
      actor: { process: { pid: 4242, uid: "platform-probe:4242" } },
    },
    { ...logon, event_id: globalThis.crypto.randomUUID(), status_id: 1 },
    {
      ...logon,
      event_id: globalThis.crypto.randomUUID(),
      status_id: 2,
      status_code: "0xc000006d",
      status_detail: "0xc000006a",
    },
  ];
}

/** What the three classes' elements share, a minute old, with an id of its own. */
const linuxBase = () => ({
  event_id: globalThis.crypto.randomUUID(),
  class_uid: 3002,
  category_uid: 3,
  activity_id: 1,
  time: String(BigInt(Date.now() - 60_000) * 1_000_000n),
  user: { uid: "1000", name: "platform.linux", domain: "-" },
});

/** A logon by SSH that was accepted, as SPEC-042 §Data contracts §4 writes it. */
export function sshLogon(members: Record<string, unknown> = {}): WireEvent {
  return {
    ...linuxBase(),
    status_id: 1,
    service: { name: "ssh" },
    logon_type_id: 10,
    auth_protocol: "publickey",
    auth_protocol_id: 99,
    src_endpoint: { ip: "192.0.2.42" },
    ...members,
  };
}

/** One that was refused, for a wrong password unless it says another word. */
export const sshRefusal = (members: Record<string, unknown> = {}): WireEvent =>
  sshLogon({
    status_id: 2,
    auth_protocol: "password",
    cg_logon_outcome: "wrong_credential",
    ...members,
  });

/** A use of sudo that was accepted. */
export function sudoUse(members: Record<string, unknown> = {}): WireEvent {
  return {
    ...linuxBase(),
    status_id: 1,
    service: { name: "sudo" },
    logon_type_id: 99,
    auth_protocol: "-",
    auth_protocol_id: 0,
    cg_target_user: { name: "platform.target" },
    ...members,
  };
}

/** `event` without the member `name`. */
export function without(event: WireEvent, name: string): WireEvent {
  const { [name]: _omitted, ...rest } = event;
  return rest as WireEvent;
}

/** The platforms of the agent's stored events, each once. */
export async function storedPlatforms(config: Config, agentId: string): Promise<string[]> {
  return withChClient(config, config.INGEST_CH_DB, async (ch) => {
    const rs = await ch.query({
      query:
        "SELECT DISTINCT platform FROM cges_events WHERE agent_id = {id:UUID} ORDER BY platform",
      query_params: { id: agentId },
      format: "JSONEachRow",
    });
    return (await rs.json<{ platform: string }>()).map((r) => r.platform);
  });
}

/** Every column of the agent's rows in `table`. */
export async function storedRows(
  config: Config,
  table: "cges_events" | "heartbeats",
  agentId: string,
): Promise<Record<string, unknown>[]> {
  return withChClient(config, config.INGEST_CH_DB, async (ch) => {
    const rs = await ch.query({
      query: `SELECT * FROM ${table} WHERE agent_id = {id:UUID}`,
      query_params: { id: agentId },
      format: "JSONEachRow",
    });
    return rs.json<Record<string, unknown>>();
  });
}

/** An agent that said `platform` when it enrolled. */
export const enrolledAs = async (
  harness: RenewHarness,
  config: Config,
  platform: string,
): Promise<AgentIdentity> => enroll(harness.enrollUrl, await issueToken(config), { platform });

/**
 * Asserts that a request of the agent's with `events` is refused whole: `400`, nothing of it stored,
 * the good events among them included, and nothing of an event in the log. The agent has stored
 * nothing before. Returns the log's one line of the refusal.
 */
export async function refusedWhole(
  harness: RenewHarness,
  config: Config,
  identity: AgentIdentity,
  events: WireEvent[],
): Promise<LogLine> {
  const from = harness.logs.length;
  expect(await heartbeat(harness, identity, { events })).toEqual({
    status: 400,
    body: { error: "invalid_request" },
  });
  expect(await storedRows(config, "cges_events", identity.agentId)).toEqual([]);
  expect(await storedRows(config, "heartbeats", identity.agentId)).toEqual([]);
  const lines = harness.logs.slice(from);
  const logged = JSON.stringify(lines);
  for (const text of [...EVENT_TEXTS, ...events.map((e) => e.event_id)]) {
    expect(logged, text).not.toContain(text);
  }
  const refusals = lines.filter((line) => line.msg === "heartbeat rejected");
  expect(refusals).toHaveLength(1);
  return refusals[0] as LogLine;
}
