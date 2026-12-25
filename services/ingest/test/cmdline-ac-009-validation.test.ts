import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { getHeartbeats, issueToken } from "./helpers/db.js";
import {
  type AgentIdentity,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./helpers/test-client.js";
import { withChClient } from "./helpers/throwaway.js";

// cmdline_ac_009 — SPEC-021 §Data contracts §2, the server's side: a Launch's line, its user's SID
// and the three markers are stored; an older agent's element, with `subject_user_sid` and without
// `user` or a marker, is still accepted, stores nothing of that SID and reads as unknown; and a
// line, a `user` or a marker of another form refuses the POST whole, which stores nothing.

/** `CREATED_NS` is a process's creation, and the event's own time. */
const CREATED_NS = 1_798_192_800_123_580_245n;
const SID = "S-1-5-21-1004336348-1177238915-682003330-1001";
const EMOJI = String.fromCodePoint(0x1f600);

let config: Config;
let server: IngestServer;

beforeAll(async () => {
  config = inject("ingestConfig");
  server = await startIngest(config);
});

afterAll(async () => {
  await server?.close();
});

type Members = Record<string, unknown>;

/** A 1007 element whose `process` has these members and none of SPEC-021's. */
function element(agentId: string, members: Members, activityId = 1) {
  return {
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: activityId,
    time: CREATED_NS.toString(),
    process: {
      pid: 4321,
      uid: `${agentId}:4321:${CREATED_NS}`,
      name: "probe.exe",
      created_time: CREATED_NS.toString(),
      parent_pid: 4,
      image_file_name: "C:\\Probe\\probe.exe",
      ...members,
    },
  };
}

/** What an agent that implements SPEC-021 sends of a joined Launch. */
const LAUNCH: Members = {
  command_line: "probe.exe --password <redacted> report.txt",
  user: { uid: SID },
  cg_cmd_line_redacted: true,
  cg_cmd_line_possibly_truncated: true,
  cg_kernel_record_unavailable: false,
};

async function enrolled(): Promise<AgentIdentity> {
  return enroll(server.enrollUrl, await issueToken(config));
}

async function post(identity: AgentIdentity, events: Record<string, unknown>[]) {
  return postHeartbeat(server.heartbeatUrl, {
    caCertPem: server.caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity, { events }),
  });
}

/** Every column of the agent's rows in `table`. */
async function rowsOf(table: string, agentId: string): Promise<Record<string, unknown>[]> {
  return withChClient(config, config.INGEST_CH_DB, async (ch) => {
    const rs = await ch.query({
      query: `SELECT * FROM ${table} WHERE agent_id = {id:UUID} ORDER BY event_id`,
      query_params: { id: agentId },
      format: "JSONEachRow",
    });
    return rs.json<Record<string, unknown>>();
  });
}

/** Post one element of an agent of its own, which is accepted, and return its row. */
async function stored(members: Members, activityId = 1): Promise<Record<string, unknown>> {
  const identity = await enrolled();
  const sent = element(identity.agentId, members, activityId);
  const result = await post(identity, [sent]);
  expect(result.status, result.bodyText).toBe(200);
  const rows = await rowsOf("cges_events", identity.agentId);
  expect(rows.map((r) => r.event_id)).toEqual([sent.event_id]);
  return rows[0] as Record<string, unknown>;
}

describe("cmdline_ac_009 — what is stored", () => {
  test("a joined Launch's line, its user's SID and its three markers", async () => {
    expect(await stored(LAUNCH)).toMatchObject({
      process_command_line: "probe.exe --password <redacted> report.txt",
      process_user_uid: SID,
      process_cmd_line_redacted: true,
      process_cmd_line_possibly_truncated: true,
      process_kernel_record_unavailable: false,
      subject_user_sid: "",
    });
  });

  test("each marker in its own column", async () => {
    const columns = {
      cg_cmd_line_redacted: "process_cmd_line_redacted",
      cg_cmd_line_possibly_truncated: "process_cmd_line_possibly_truncated",
      cg_kernel_record_unavailable: "process_kernel_record_unavailable",
    };
    for (const marker of Object.keys(columns)) {
      const markers = Object.fromEntries(Object.keys(columns).map((m) => [m, m === marker]));
      const row = await stored({ command_line: "", ...markers });
      expect(row, marker).toMatchObject(
        Object.fromEntries(Object.entries(columns).map(([m, column]) => [column, m === marker])),
      );
    }
  });

  test("a Terminate, with no line, no user and its markers false", async () => {
    const row = await stored(
      {
        command_line: "",
        exit_code: 0,
        cg_cmd_line_redacted: false,
        cg_cmd_line_possibly_truncated: false,
        cg_kernel_record_unavailable: false,
      },
      2,
    );
    expect(row).toMatchObject({
      process_command_line: "",
      process_user_uid: "",
      process_cmd_line_redacted: false,
      process_cmd_line_possibly_truncated: false,
      process_kernel_record_unavailable: false,
    });
  });

  test("an older agent's Launch: nothing of its subject_user_sid, and its line unknown", async () => {
    const row = await stored({ command_line: "", subject_user_sid: SID });
    expect(row).toMatchObject({
      process_command_line: "",
      process_user_uid: "",
      process_cmd_line_redacted: false,
      process_cmd_line_possibly_truncated: false,
      process_kernel_record_unavailable: true,
      subject_user_sid: "",
    });
    expect(JSON.stringify(row)).not.toContain(SID);
  });

  test("beside a new agent's, an older one's element of the same POST keeps the defaults", async () => {
    const identity = await enrolled();
    const joined = element(identity.agentId, LAUNCH);
    const older = element(identity.agentId, { command_line: "", subject_user_sid: "" });
    const result = await post(identity, [joined, older]);
    expect(result.status, result.bodyText).toBe(200);
    const rows = await rowsOf("cges_events", identity.agentId);
    const unavailable = new Map(
      rows.map((r) => [r.event_id, r.process_kernel_record_unavailable] as const),
    );
    expect(unavailable.get(joined.event_id)).toBe(false);
    expect(unavailable.get(older.event_id)).toBe(true);
  });

  test("no other member of `user`", async () => {
    const row = await stored({ ...LAUNCH, user: { uid: SID, name: "ac-009-a-name", domain: "D" } });
    expect(row.process_user_uid).toBe(SID);
    expect(JSON.stringify(row)).not.toContain("ac-009-a-name");
  });

  test.each<[string, string]>([
    ["4096 units", "a".repeat(4096)],
    ["2048 surrogate pairs", EMOJI.repeat(2048)],
  ])("a line of %s, whole", async (_name, line) => {
    expect((await stored({ ...LAUNCH, command_line: line })).process_command_line).toBe(line);
  });

  test.each<[string, string]>([
    ["LocalSystem", "S-1-5-18"],
    ["one field", "S-1-0"],
    ["256 characters", `S-1-${"5".repeat(252)}`],
  ])("a SID: %s", async (_name, uid) => {
    expect((await stored({ ...LAUNCH, user: { uid } })).process_user_uid).toBe(uid);
  });
});

describe("cmdline_ac_009 — what is refused", () => {
  test.each<[string, Members]>([
    ["a line of 4097 units", { command_line: "a".repeat(4097) }],
    ["a line of 2049 surrogate pairs", { command_line: EMOJI.repeat(2049) }],
    ["no line", { command_line: undefined }],
    ["a user without uid", { user: {} }],
    ["a user with a name alone", { user: { name: "bob" } }],
    ["a user that is null", { user: null }],
    ["a user that is text", { user: SID }],
    ["a uid that is empty", { user: { uid: "" } }],
    ["a uid of 257 characters", { user: { uid: `S-1-${"5".repeat(253)}` } }],
    ["a uid with no field", { user: { uid: "S-1-" } }],
    ["a uid that ends in a dash", { user: { uid: "S-1-5-" } }],
    ["a uid with an empty field", { user: { uid: "S-1-5--18" } }],
    ["a uid with letters", { user: { uid: "S-1-5-bob" } }],
    ["a uid in lower case", { user: { uid: "s-1-5-18" } }],
    ["a uid of another revision", { user: { uid: "S-2-5-18" } }],
    ["a uid with a line break after it", { user: { uid: "S-1-5-18\n" } }],
    ["a uid with text before it", { user: { uid: " S-1-5-18" } }],
    ["a uid that is a number", { user: { uid: 18 } }],
    ["a redacted marker that is text", { cg_cmd_line_redacted: "true" }],
    ["a truncated marker that is a number", { cg_cmd_line_possibly_truncated: 1 }],
    ["an unavailable marker that is null", { cg_kernel_record_unavailable: null }],
  ])("%s: 400, and nothing stored", async (_name, members) => {
    const identity = await enrolled();
    const result = await post(identity, [
      element(identity.agentId, LAUNCH),
      element(identity.agentId, { ...LAUNCH, ...members }),
    ]);
    expect(result.status, result.bodyText).toBe(400);
    expect(JSON.parse(result.bodyText)).toEqual({ error: "invalid_request" });
    expect(await rowsOf("cges_events", identity.agentId)).toEqual([]);
    expect(await rowsOf("cges_quarantine", identity.agentId)).toEqual([]);
    expect(await getHeartbeats(config, identity.agentId)).toEqual([]);
  });
});
