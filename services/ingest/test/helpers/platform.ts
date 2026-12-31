import type { Config } from "../../src/config.js";
import { withChClient } from "./throwaway.js";

// SPEC-042 — what an agent of Windows sends, one element of each shape the wire takes, and what the
// store holds of an agent. The addresses are of the documentation ranges and the account is made up.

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
