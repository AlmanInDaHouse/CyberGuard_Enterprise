import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { OuterEnvelopeSchema } from "../src/schemas.js";

// Debt #39 — the CGES examples of the three classes the agent sends carry the wire's
// members. Each example, without the members event.json requires and the wire does not
// carry (debt #58), is an element the server's structural validation reads
// (services/ingest/src/schemas.ts) with nothing left out: zod drops a member it does not
// know, so an example member the wire lacks fails the comparison, and a member the server
// requires that the example lacks fails the parse. An optional member the example leaves
// out passes.

const EXAMPLES = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "schemas",
  "cges",
  "v0.1",
  "examples",
);

/** event.json's required members that no element of the wire carries (debt #58). */
const STORED_ONLY = [
  "schema_version",
  "ocsf_version",
  "cg_ingested_at",
  "severity_id",
  "cg_agent",
  "cg_org",
];

const CASES: [string, number][] = [
  ["01_process_start.json", 1007],
  ["02_process_terminate.json", 1007],
  ["03_process_start_unresolved_parent.json", 1007],
  ["08_process_start_command_line.json", 1007],
  ["02_network_connection.json", 4001],
  ["03_auth_login_success.json", 3002],
  ["10_auth_ssh_refused.json", 3002],
  ["11_auth_sudo.json", 3002],
];

/** The example as the agent would send it. */
function wireElement(file: string): Record<string, unknown> {
  const example = JSON.parse(readFileSync(join(EXAMPLES, file), "utf8")) as Record<string, unknown>;
  // 3002 carries category_uid on the wire (SPEC-020 §Data contracts); 1007 and 4001 do not.
  const dropped = new Set(
    example.class_uid === 3002 ? STORED_ONLY : [...STORED_ONLY, "category_uid"],
  );
  return Object.fromEntries(Object.entries(example).filter(([member]) => !dropped.has(member)));
}

/** An outer envelope around `events`, read by the schema alone (no signature is checked). */
function envelope(events: unknown[]): unknown {
  const agentId = globalThis.crypto.randomUUID();
  return {
    outer_envelope_version: "0.1.0",
    agent_id: agentId,
    sequence_number: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    sent_at: "2026-05-19T10:23:11.000Z",
    body: {
      envelope_version: "0.1.0",
      agent: {
        agent_id: agentId,
        agent_version: "0.4.2",
        agent_platform: "windows",
        agent_hostname: "FIN-PC-014",
      },
      sequence_number: 1,
      sent_at: "2026-05-19T10:23:11.000Z",
      status: "online",
      uptime_seconds: 60,
      events,
    },
    signature: "AAAA",
  };
}

describe("debt #39: the agent classes' CGES examples carry the wire's members", () => {
  test.each(CASES)("%s is an element of class %i on the wire", (file, classUid) => {
    const element = wireElement(file);
    expect(element.class_uid).toBe(classUid);
    const parsed = OuterEnvelopeSchema.safeParse(envelope([element]));
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
    expect(parsed.data?.body.events[0]).toStrictEqual(element);
  });
});
